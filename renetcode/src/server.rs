use std::{collections::HashMap, net::SocketAddr, time::Duration};
use rayon::{
    prelude::*,
    ThreadPool
};
use crate::{
    crypto::{derive_connection_key, generate_random_bytes},
    packet::{ChallengeToken, Packet, PacketType},
    replay_protection::ReplayProtection,
    token::PrivateConnectToken,
    NetcodeError, NETCODE_CONNECT_TOKEN_PRIVATE_BYTES, NETCODE_CONNECT_TOKEN_XNONCE_BYTES, NETCODE_KEY_BYTES, NETCODE_MAC_BYTES,
    NETCODE_MAX_CLIENTS, NETCODE_MAX_PACKET_BYTES, NETCODE_MAX_PAYLOAD_BYTES, NETCODE_MAX_PENDING_CLIENTS, NETCODE_SEND_RATE,
    NETCODE_USER_DATA_BYTES, NETCODE_VERSION_INFO,
};

const HANDSHAKE_SEQUENCE_START: u64 = 1 << 63;
const DEFAULT_MAX_CONNECT_TOKEN_ENTRIES: usize = NETCODE_MAX_CLIENTS * 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    Disconnected,
    PendingResponse,
    Connected,
}

#[derive(Debug, Clone)]
struct Connection {
    confirmed: bool,
    client_id: u64,
    state: ConnectionState,
    send_key: [u8; NETCODE_KEY_BYTES],
    receive_key: [u8; NETCODE_KEY_BYTES],
    user_data: [u8; NETCODE_USER_DATA_BYTES],
    addr: SocketAddr,
    last_packet_received_time: Duration,
    last_packet_send_time: Duration,
    last_keep_alive_send_time: Duration,
    timeout_seconds: i32,
    sequence: u64,
    expire_timestamp: u64,
    token_mac: [u8; NETCODE_MAC_BYTES],
    client_salt: [u8; 8],
    server_nonce: [u8; 8],
    replay_protection: ReplayProtection,
}

#[derive(Debug, Copy, Clone)]
struct ConnectTokenEntry
{
    address: SocketAddr,
    client_salt: [u8; 8],
    expire_timestamp: u64,
    consumed: bool
}

/// A server that can generate packets from connect clients, that are encrypted, or process
/// incoming encrypted packets from clients. The server is agnostic from the transport layer, only
/// consuming and generating bytes that can be transported in any way desired.
#[derive(Debug)]
pub struct NetcodeServer
{
    clients: Box<[Option<Connection>]>,
    client_slots_by_id: HashMap<u64, usize>,
    client_slots_by_addr: HashMap<SocketAddr, usize>,
    pending_clients: HashMap<SocketAddr, Connection>,
    connect_token_entries: HashMap<[u8; NETCODE_MAC_BYTES], ConnectTokenEntry>,
    max_connect_token_entries: usize,
    protocol_id: u64,
    connect_key: [u8; NETCODE_KEY_BYTES],
    max_clients: usize,
    challenge_sequence: u64,
    challenge_key: [u8; NETCODE_KEY_BYTES],
    public_addresses: Vec<SocketAddr>,
    start_timestamp_us: u128,
    current_time: Duration,
    global_sequence: u64,
    secure: bool,
    out: [u8; NETCODE_MAX_PACKET_BYTES],
}

/// Result from processing an packet in the server
#[derive(Debug, PartialEq, Eq)]
pub enum ServerResult<'a, 's> {
    /// Nothing needs to be done.
    None,
    /// A packet to be sent back to the processed address.
    PacketToSend { addr: SocketAddr, payload: &'s mut [u8] },
    /// A payload received from the client.
    Payload { client_id: u64, payload: &'a [u8] },
    /// A new client has connected
    ClientConnected {
        client_id: u64,
        addr: SocketAddr,
        user_data: Box<[u8; NETCODE_USER_DATA_BYTES]>,
        payload: &'s mut [u8],
    },
    /// The client connection has been terminated.
    ClientDisconnected {
        client_id: u64,
        addr: SocketAddr,
        payload: Option<&'s mut [u8]>,
    },
}

/// Configuration to establish a secure or unsecure connection with the server.
pub enum ServerAuthentication {
    /// Establishes a safe connection using a private key for encryption. The private key cannot be
    /// shared with the client. Connections are stablished using [crate::token::ConnectToken].
    ///
    /// See also [ClientAuthentication::Secure][crate::ClientAuthentication::Secure]
    Secure { private_key: [u8; NETCODE_KEY_BYTES] },
    /// Establishes unsafe connections with clients, useful for testing and prototyping.
    ///
    /// See also [ClientAuthentication::Unsecure][crate::ClientAuthentication::Unsecure]
    Unsecure,
}

pub struct ServerConfig {
    pub current_time: Duration,
    /// Maximum numbers of clients that can be connected at a time
    pub max_clients: usize,
    /// Unique identifier for this particular game/application.
    /// You can use a hash function with the current version of the game to generate this value
    /// so that older versions cannot connect to newer versions.
    pub protocol_id: u64,
    /// Publicly available addresses to which clients will attempt to connect.
    pub public_addresses: Vec<SocketAddr>,
    /// Authentication configuration for the server
    pub authentication: ServerAuthentication,
}

impl NetcodeServer {
    pub fn new(config: ServerConfig) -> Self {
        if config.max_clients > NETCODE_MAX_CLIENTS {
            // TODO: do we really need to set a max?
            //       only using for token entries
            panic!("The max clients allowed is {}", NETCODE_MAX_CLIENTS);
        }
        let challenge_key = generate_random_bytes();
        let clients = vec![None; config.max_clients].into_boxed_slice();

        let connect_key = match config.authentication {
            ServerAuthentication::Unsecure => [0; NETCODE_KEY_BYTES],
            ServerAuthentication::Secure { private_key } => private_key,
        };

        let secure = match config.authentication {
            ServerAuthentication::Unsecure => false,
            ServerAuthentication::Secure { .. } => true,
        };

        Self {
            clients,
            client_slots_by_id: HashMap::new(),
            client_slots_by_addr: HashMap::new(),
            connect_token_entries: HashMap::new(),
            max_connect_token_entries: DEFAULT_MAX_CONNECT_TOKEN_ENTRIES,
            pending_clients: HashMap::new(),
            protocol_id: config.protocol_id,
            connect_key,
            max_clients: config.max_clients,
            challenge_sequence: 0,
            global_sequence: HANDSHAKE_SEQUENCE_START,
            challenge_key,
            public_addresses: config.public_addresses,
            start_timestamp_us: config.current_time.as_micros(),
            current_time: config.current_time,
            secure,
            out: [0u8; NETCODE_MAX_PACKET_BYTES],
        }
    }

    #[doc(hidden)]
    pub fn __test() -> Self {
        let config = ServerConfig {
            current_time: Duration::ZERO,
            max_clients: 32,
            protocol_id: 0,
            public_addresses: vec!["127.0.0.1:0".parse().unwrap()],
            authentication: ServerAuthentication::Unsecure,
        };
        Self::new(config)
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.public_addresses.clone()
    }

    pub fn current_time(&self) -> Duration {
        self.current_time
    }

    fn find_or_add_connect_token_entry(&mut self, mac: [u8; NETCODE_MAC_BYTES], new_entry: ConnectTokenEntry) -> bool
    {
        if let Some(entry) = self.connect_token_entries.get(&mac)
        {
            return !entry.consumed && entry.address == new_entry.address && entry.client_salt == new_entry.client_salt;
        }

        if self.connect_token_entries.len() >= self.max_connect_token_entries
        {
            let current_timestamp = self.current_time.as_secs();

            self.connect_token_entries.retain(|_, entry| entry.expire_timestamp > current_timestamp);

            if self.connect_token_entries.len() >= self.max_connect_token_entries
            {
                return false;
            }
        }

        self.connect_token_entries.insert(mac, new_entry);

        true
    }

    pub fn set_max_connect_token_entries(&mut self, max_entries: usize)
    {
        self.max_connect_token_entries = max_entries;
    }

    /// Returns the user data from the connected client.
    pub fn user_data(&self, client_id: u64) -> Option<[u8; NETCODE_USER_DATA_BYTES]>
    {
        if let Some(client) = self.client_by_id(client_id)
        {
            return Some(client.user_data);
        }

        None
    }

    /// Returns the duration since the connected client last received a packet.
    /// Useful to detect users that are timing out.
    pub fn time_since_last_received_packet(&self, client_id: u64) -> Option<Duration>
    {
        if let Some(client) = self.client_by_id(client_id)
        {
            let time = self.current_time - client.last_packet_received_time;
            return Some(time);
        }

        None
    }

    /// Returns the client address if connected.
    pub fn client_addr(&self, client_id: u64) -> Option<SocketAddr>
    {
        if let Some(client) = self.client_by_id(client_id)
        {
            return Some(client.addr);
        }

        None
    }

    fn client_by_id(&self, client_id: u64) -> Option<&Connection>
    {
        let slot = *self.client_slots_by_id.get(&client_id)?;

        self.clients[slot].as_ref()
    }

    fn handle_connection_request<'a>(&mut self, addr: SocketAddr, version_info: [u8; 13], protocol_id: u64, expire_timestamp: u64, 
        xnonce: [u8; NETCODE_CONNECT_TOKEN_XNONCE_BYTES], data: [u8; NETCODE_CONNECT_TOKEN_PRIVATE_BYTES], client_salt: [u8; 8]) -> Result<ServerResult<'a, '_>, NetcodeError>
    {
        if version_info != *NETCODE_VERSION_INFO {
            return Err(NetcodeError::InvalidVersion);
        }

        if protocol_id != self.protocol_id {
            return Err(NetcodeError::InvalidProtocolID);
        }

        if self.current_time.as_secs() >= expire_timestamp {
            return Err(NetcodeError::Expired);
        }

        let connect_token = PrivateConnectToken::decode(&data, self.protocol_id, expire_timestamp, &xnonce, &self.connect_key)?;

        if self.secure && u128::from(connect_token.create_timestamp_us) <= self.start_timestamp_us
        {
            return Err(NetcodeError::Expired);
        }

        // Skip host list check when unsecure
        if self.secure {
            let in_host_list = connect_token
                .server_addresses
                .iter()
                .filter_map(|host| *host)
                .any(|addr| self.public_addresses.contains(&addr));

            if !in_host_list {
                return Err(NetcodeError::NotInHostList);
            }
        }

        let addr_already_connected = self.client_slots_by_addr.contains_key(&addr);
        let id_already_connected = self.client_slots_by_id.contains_key(&connect_token.client_id);

        if id_already_connected || addr_already_connected
        {
            log::debug!(
                "Connection request denied: client {} already connected (address: {}).",
                connect_token.client_id,
                addr
            );
            return Ok(ServerResult::None);
        }

        if !self.pending_clients.contains_key(&addr) && self.pending_clients.len() >= NETCODE_MAX_PENDING_CLIENTS {
            log::warn!(
                "Connection request denied: reached max amount allowed of pending clients ({}).",
                NETCODE_MAX_PENDING_CLIENTS
            );
            return Ok(ServerResult::None);
        }

        let mut mac = [0u8; NETCODE_MAC_BYTES];
        mac.copy_from_slice(&data[NETCODE_CONNECT_TOKEN_PRIVATE_BYTES - NETCODE_MAC_BYTES..]);

        let connect_token_entry = ConnectTokenEntry {
            address: addr,
            client_salt,
            expire_timestamp,
            consumed: false
        };

        if !self.find_or_add_connect_token_entry(mac, connect_token_entry) {
            log::warn!("Connection request denied: unable to add connect token entry");
            return Ok(ServerResult::None);
        }

        if self.global_sequence == u64::MAX || self.challenge_sequence == u64::MAX
        {
            return Err(NetcodeError::DuplicatedSequence);
        }

        if self.pending_clients.get(&addr).is_some_and(|pending| pending.token_mac != mac)
        {
            if let Some(pending) = self.pending_clients.remove(&addr)
            {
                if let Some(entry) = self.connect_token_entries.get_mut(&pending.token_mac)
                {
                    entry.consumed = true;
                }
            }
        }

        let server_nonce = match self.pending_clients.get(&addr) {
            Some(pending) if pending.token_mac == mac && pending.client_salt == client_salt => pending.server_nonce,
            _ => generate_random_bytes()
        };

        let send_key = derive_connection_key(&connect_token.server_to_client_key, &client_salt, &server_nonce);
        let receive_key = derive_connection_key(&connect_token.client_to_server_key, &client_salt, &server_nonce);

        if self.connected_clients() >= self.max_clients
        {
            self.pending_clients.remove(&addr);

            if let Some(entry) = self.connect_token_entries.get_mut(&mac)
            {
                entry.consumed = true;
            }

            let packet = Packet::ConnectionDenied { server_nonce };
            let len = packet.encode(
                &mut self.out,
                self.protocol_id,
                Some((self.global_sequence, &send_key))
            )?;
            self.global_sequence += 1;
            return Ok(ServerResult::PacketToSend {
                addr,
                payload: &mut self.out[..len],
            });
        }

        self.challenge_sequence += 1;
        let packet = Packet::generate_challenge(
            connect_token.client_id, 
            &connect_token.user_data, 
            self.challenge_sequence,
            &self.challenge_key, 
            server_nonce, 
            &mac
        )?;

        let len = packet.encode(&mut self.out, self.protocol_id, Some((self.global_sequence, &send_key)))?;
        self.global_sequence += 1;

        log::trace!("Connection request from Client {}", connect_token.client_id);

        let pending = self.pending_clients.entry(addr).or_insert_with(|| Connection {
            confirmed: false,
            sequence: 0,
            client_id: connect_token.client_id,
            last_packet_received_time: self.current_time,
            last_packet_send_time: self.current_time,
            last_keep_alive_send_time: self.current_time,
            addr,
            state: ConnectionState::PendingResponse,
            send_key,
            receive_key,
            timeout_seconds: connect_token.timeout_seconds,
            expire_timestamp,
            user_data: connect_token.user_data,
            token_mac: mac,
            client_salt,
            server_nonce,
            replay_protection: ReplayProtection::new()
        });

        pending.last_packet_send_time = self.current_time;

        Ok(ServerResult::PacketToSend {
            addr,
            payload: &mut self.out[..len],
        })
    }

    /// Returns an encoded packet payload to be sent to the client
    pub fn generate_payload_packet<'s>(&'s mut self, client_id: u64, payload: &[u8]) -> Result<(SocketAddr, &'s mut [u8]), NetcodeError>
    {
        if payload.len() > NETCODE_MAX_PAYLOAD_BYTES
        {
            return Err(NetcodeError::PayloadAboveLimit);
        }

        let slot = *self.client_slots_by_id.get(&client_id).ok_or(NetcodeError::ClientNotFound)?;
        let client = self.clients[slot].as_mut().unwrap();

        encode_payload_packet(client, &mut self.out, self.protocol_id, self.current_time, payload)
    }

    pub fn generate_payload_packets<P, F>(&mut self, packets: &HashMap<u64, &[P]>, pool: &ThreadPool, parallel: bool, send: F)
    where P: AsRef<[u8]> + Sync, F: Fn(u64, Result<(SocketAddr, &[u8]), NetcodeError>) -> bool + Sync
    {
        let protocol_id = self.protocol_id;
        let current_time = self.current_time;

        for &client_id in packets.keys()
        {
            if !self.client_slots_by_id.contains_key(&client_id)
            {
                send(client_id, Err(NetcodeError::ClientNotFound));
            }
        }

        let process_client = |client: &mut Connection| {
            let Some(payloads) = packets.get(&client.client_id) else {
                return;
            };

            let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];

            for payload in *payloads
            {
                let result = encode_payload_packet(client, &mut buffer, protocol_id, current_time, payload.as_ref())
                    .map(|(addr, bytes)| (addr, &*bytes));

                let failed = result.is_err();

                if !send(client.client_id, result) || failed
                {
                    break;
                }
            }
        };

        if parallel && pool.current_num_threads() > 1
        {
            pool.install(|| {
                self.clients.par_iter_mut()
                    .filter_map(Option::as_mut)
                    .for_each(process_client);
            });
        }
        else
        {
            self.clients.iter_mut()
                .filter_map(Option::as_mut)
                .for_each(process_client);
        }
    }

    /// Process an packet from the especifed address. Returns a server result, check out
    /// [ServerResult].
    pub fn process_packet<'a, 's>(&'s mut self, addr: SocketAddr, buffer: &'a mut [u8]) -> ServerResult<'a, 's> {
        match self.process_packet_internal(addr, buffer) {
            Err(e) => {
                log::error!("Failed to process packet: {}", e);
                ServerResult::None
            }
            Ok(r) => r,
        }
    }

    fn process_packet_internal<'a, 's>(&'s mut self, addr: SocketAddr, buffer: &'a mut [u8]) -> Result<ServerResult<'a, 's>, NetcodeError>
    {
        if buffer.len() < 2 + NETCODE_MAC_BYTES
        {
            return Err(NetcodeError::PacketTooSmall);
        }

        let packet_type = buffer[0] & 0x0f;

        // Handle connected client
        if let Some(&slot) = self.client_slots_by_addr.get(&addr)
        {
            let client = self.clients[slot].as_mut().unwrap();

            if packet_type != PacketType::KeepAlive as u8 &&
                packet_type != PacketType::Payload as u8 &&
                packet_type != PacketType::Disconnect as u8
            {
                return Ok(ServerResult::None);
            }

            let (_, packet) = Packet::decode(
                buffer,
                self.protocol_id,
                Some(&client.receive_key),
                Some(&mut client.replay_protection),
            )?;
            log::trace!(
                "Received packet from connected client ({}): {:?}",
                client.client_id,
                packet.packet_type()
            );

            client.last_packet_received_time = self.current_time;
            match client.state {
                ConnectionState::Connected => match packet {
                    Packet::Disconnect => {
                        client.state = ConnectionState::Disconnected;
                        let client_id = client.client_id;

                        self.clients[slot] = None;
                        self.client_slots_by_id.remove(&client_id);
                        self.client_slots_by_addr.remove(&addr);

                        log::trace!("Client {} requested to disconnect", client_id);
                        return Ok(ServerResult::ClientDisconnected {
                            client_id,
                            addr,
                            payload: None,
                        });
                    }
                    Packet::Payload(payload) => {
                        if !client.confirmed {
                            log::trace!("Confirmed connection for Client {}", client.client_id);
                            client.confirmed = true;
                        }
                        return Ok(ServerResult::Payload {
                            client_id: client.client_id,
                            payload,
                        });
                    }
                    Packet::KeepAlive { .. } => {
                        if !client.confirmed {
                            log::trace!("Confirmed connection for Client {}", client.client_id);
                            client.confirmed = true;
                        }
                        return Ok(ServerResult::None);
                    }
                    _ => return Ok(ServerResult::None),
                },
                _ => return Ok(ServerResult::None),
            }
        }

        // Handle pending client
        if let Some(pending) = self.pending_clients.get_mut(&addr) {
            if packet_type != PacketType::ConnectionRequest as u8 && packet_type != PacketType::Response as u8 && packet_type != PacketType::Disconnect as u8
            {
                return Ok(ServerResult::None);
            }

            if self.current_time.as_secs() >= pending.expire_timestamp
            {
                return Ok(ServerResult::None);
            }

            let (_, packet) = Packet::decode(
                buffer,
                self.protocol_id,
                Some(&pending.receive_key),
                Some(&mut pending.replay_protection),
            )?;

            log::trace!("Received packet from pending client ({}): {:?}", addr, packet.packet_type());
            match packet {
                Packet::ConnectionRequest {
                    protocol_id,
                    expire_timestamp,
                    data,
                    xnonce,
                    version_info,
                    client_salt
                } => {
                    return self.handle_connection_request(addr, version_info, protocol_id, expire_timestamp, xnonce, data, client_salt);
                }
                Packet::Disconnect => {
                    if let Some(entry) = self.connect_token_entries.get_mut(&pending.token_mac)
                    {
                        entry.consumed = true;
                    }

                    self.pending_clients.remove(&addr);

                    return Ok(ServerResult::None);
                }
                Packet::Response {
                    token_data,
                    token_sequence,
                } => {
                    let challenge_token = ChallengeToken::decode(token_data, token_sequence, &self.challenge_key, &pending.token_mac)?;

                    if challenge_token.client_id != pending.client_id
                    {
                        return Ok(ServerResult::None);
                    }

                    let Some(entry) = self.connect_token_entries.get(&pending.token_mac) else {
                        return Ok(ServerResult::None);
                    };

                    if entry.consumed || entry.address != addr || entry.expire_timestamp <= self.current_time.as_secs()
                    {
                        return Ok(ServerResult::None);
                    }

                    let mut pending = self.pending_clients.remove(&addr).unwrap();

                    let Some(entry) = self.connect_token_entries.get_mut(&pending.token_mac) else {
                        return Ok(ServerResult::None);
                    };

                    entry.consumed = true;

                    if self.client_slots_by_id.contains_key(&challenge_token.client_id)
                    {
                        log::debug!(
                            "Ignored connection response for Client {}, already connected.",
                            challenge_token.client_id
                        );
                        return Ok(ServerResult::None);
                    }
                    match self.clients.iter().position(|c| c.is_none()) {
                        None => {
                            if self.global_sequence == u64::MAX
                            {
                                return Err(NetcodeError::DuplicatedSequence);
                            }

                            let packet = Packet::ConnectionDenied {
                                server_nonce: pending.server_nonce
                            };

                            let len = packet.encode(&mut self.out, self.protocol_id, Some((self.global_sequence, &pending.send_key)))?;
                            self.global_sequence += 1;
                            return Ok(ServerResult::PacketToSend {
                                addr,
                                payload: &mut self.out[..len],
                            });
                        }
                        Some(client_index) => {
                            pending.state = ConnectionState::Connected;
                            pending.user_data = challenge_token.user_data;
                            pending.last_packet_received_time = self.current_time;
                            pending.last_packet_send_time = self.current_time;
                            pending.last_keep_alive_send_time = self.current_time;

                            let packet = Packet::KeepAlive {
                                max_clients: self.max_clients as u32,
                                client_index: client_index as u32,
                            };
                            let len = packet.encode(&mut self.out, self.protocol_id, Some((pending.sequence, &pending.send_key)))?;
                            pending.sequence += 1;

                            let client_id: u64 = pending.client_id;
                            let user_data: [u8; NETCODE_USER_DATA_BYTES] = pending.user_data;

                            self.clients[client_index] = Some(pending);
                            self.client_slots_by_id.insert(client_id, client_index);
                            self.client_slots_by_addr.insert(addr, client_index);

                            return Ok(ServerResult::ClientConnected {
                                client_id,
                                addr,
                                user_data: Box::new(user_data),
                                payload: &mut self.out[..len],
                            });
                        }
                    }
                }
                _ => return Ok(ServerResult::None),
            }
        }

        // Handle new client
        let (_, packet) = Packet::decode(buffer, self.protocol_id, None, None)?;
        match packet {
            Packet::ConnectionRequest {
                data,
                protocol_id,
                expire_timestamp,
                xnonce,
                version_info,
                client_salt
            } => self.handle_connection_request(addr, version_info, protocol_id, expire_timestamp, xnonce, data, client_salt),
            _ => unreachable!("Decoding packet without key can only return ConnectionRequest packets"),
        }
    }

    pub fn clients_slot(&self) -> Vec<usize> {
        self.clients
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| if slot.is_some() { Some(index) } else { None })
            .collect()
    }

    /// Returns the ids from the connected clients (iterator).
    pub fn clients_id_iter(&self) -> impl Iterator<Item = u64> + '_ {
        self.clients.iter().filter_map(|slot| slot.as_ref().map(|client| client.client_id))
    }

    /// Returns the ids from the connected clients.
    pub fn clients_id(&self) -> Vec<u64> {
        self.clients_id_iter().collect()
    }

    /// Returns the maximum number of clients that can be connected.
    pub fn max_clients(&self) -> usize {
        self.max_clients
    }

    /// Update the maximum numbers of clients that can be connected
    ///
    /// Changing the `max_clients` to a lower value than the current number of connect clients
    /// does not disconnect clients. So [`NetcodeServer::connected_clients()`] can return a
    /// higher value than [`NetcodeServer::max_clients()`].
    pub fn set_max_clients(&mut self, max_clients: usize) {
        let max_clients = max_clients.min(NETCODE_MAX_CLIENTS);
        log::debug!("Netcode max_clients set to {}", max_clients);

        self.max_clients = max_clients;
    }

    /// Returns current number of clients connected.
    pub fn connected_clients(&self) -> usize
    {
        self.client_slots_by_id.len()
    }

    /// Advance the server current time, and remove any pending connections that have expired.
    pub fn update(&mut self, duration: Duration) {
        let previous_timestamp = self.current_time.as_secs();

        self.current_time += duration;

        let current_timestamp = self.current_time.as_secs();

        if current_timestamp != previous_timestamp
        {
            self.connect_token_entries.retain(|_, entry| entry.expire_timestamp > current_timestamp);
        }

        for client in self.pending_clients.values_mut()
        {
            let connection_timed_out = client.timeout_seconds > 0 && self.current_time.saturating_sub(client.last_packet_received_time) >= Duration::from_secs(client.timeout_seconds as u64);

            if current_timestamp >= client.expire_timestamp || connection_timed_out
            {
                if let Some(entry) = self.connect_token_entries.get_mut(&client.token_mac)
                {
                    entry.consumed = true;
                }

                client.state = ConnectionState::Disconnected;
            }
        }

        self.pending_clients.retain(|_, c| c.state != ConnectionState::Disconnected);
    }

    /// Updates the client, returns a ServerResult.
    ///
    /// # Example
    /// ```
    /// # use renetcode::ServerResult;
    /// # let mut server = renetcode::NetcodeServer::__test();
    /// for client_id in server.clients_id().into_iter() {
    ///     match server.update_client(client_id) {
    ///         ServerResult::PacketToSend { payload, addr } => send_to(payload, addr),
    ///         _ => { /* ... */ }
    ///     }
    /// }
    /// # fn send_to(p: &[u8], addr: std::net::SocketAddr) {}
    /// ```
    pub fn update_client(&mut self, client_id: u64) -> ServerResult<'_, '_> {
        let slot = match self.client_slots_by_id.get(&client_id) {
            None => return ServerResult::None,
            Some(&slot) => slot
        };

        if let Some(client) = &mut self.clients[slot] {
            let connection_timed_out = client.timeout_seconds > 0
                && (client.last_packet_received_time + Duration::from_secs(client.timeout_seconds as u64) < self.current_time);
            if connection_timed_out {
                log::debug!("Client {} disconnected, connection timed out", client.client_id);
                client.state = ConnectionState::Disconnected;
            }

            if client.state == ConnectionState::Disconnected {
                let packet = Packet::Disconnect;
                let sequence = client.sequence;
                let send_key = client.send_key;
                let addr = client.addr;

                self.clients[slot] = None;
                self.client_slots_by_id.remove(&client_id);
                self.client_slots_by_addr.remove(&addr);

                let len = match encode_connection_packet(&packet, &mut self.out, self.protocol_id, sequence, &send_key) {
                    Err(e) => {
                        log::error!("Failed to encode disconnect packet: {}", e);
                        return ServerResult::ClientDisconnected {
                            client_id,
                            addr,
                            payload: None,
                        };
                    }
                    Ok(len) => len,
                };

                return ServerResult::ClientDisconnected {
                    client_id,
                    addr,
                    payload: Some(&mut self.out[..len]),
                };
            }

            let last_send_time = if client.confirmed {
                client.last_packet_send_time
            } else {
                client.last_keep_alive_send_time
            };

            if last_send_time + NETCODE_SEND_RATE <= self.current_time {
                let packet = Packet::KeepAlive {
                    client_index: slot as u32,
                    max_clients: self.max_clients as u32,
                };

                let len = match encode_connection_packet(&packet, &mut self.out, self.protocol_id, client.sequence, &client.send_key) {
                    Err(e) => {
                        log::error!("Failed to encode keep alive packet: {}", e);
                        return ServerResult::None;
                    }
                    Ok(len) => len,
                };

                client.sequence += 1;
                client.last_packet_send_time = self.current_time;
                client.last_keep_alive_send_time = self.current_time;

                return ServerResult::PacketToSend {
                    addr: client.addr,
                    payload: &mut self.out[..len],
                };
            }
        }

        ServerResult::None
    }

    pub fn is_client_connected(&self, client_id: u64) -> bool
    {
        self.client_slots_by_id.contains_key(&client_id)
    }

    /// Disconnect an client and returns its address and a disconnect packet to be sent to them.
    // TODO: we can return Result<PacketToSend, NetcodeError>
    //       but the library user would need to be aware that he has to run
    //       the same code as Result::ClientDisconnected
    pub fn disconnect(&mut self, client_id: u64) -> ServerResult<'_, '_>
    {
        if let Some(slot) = self.client_slots_by_id.remove(&client_id)
        {
            let client = self.clients[slot].take().unwrap();
            self.client_slots_by_addr.remove(&client.addr);

            let packet = Packet::Disconnect;

            let len = match encode_connection_packet(&packet, &mut self.out, self.protocol_id, client.sequence, &client.send_key) {
                Err(e) => {
                    log::error!("Failed to encode disconnect packet: {}", e);
                    return ServerResult::ClientDisconnected {
                        client_id,
                        addr: client.addr,
                        payload: None,
                    };
                }
                Ok(len) => len,
            };
            return ServerResult::ClientDisconnected {
                client_id,
                addr: client.addr,
                payload: Some(&mut self.out[..len]),
            };
        }

        ServerResult::None
    }
}

fn encode_connection_packet(packet: &Packet<'_>, buffer: &mut [u8], protocol_id: u64, sequence: u64, key: &[u8; NETCODE_KEY_BYTES]) -> Result<usize, NetcodeError>
{
    if sequence >= HANDSHAKE_SEQUENCE_START
    {
        return Err(NetcodeError::DuplicatedSequence);
    }

    packet.encode(buffer, protocol_id, Some((sequence, key)))
}

fn encode_payload_packet<'a>(client: &mut Connection, buffer: &'a mut [u8], protocol_id: u64, 
    current_time: Duration, payload: &[u8]) -> Result<(SocketAddr, &'a mut [u8]), NetcodeError>
{
    if payload.len() > NETCODE_MAX_PAYLOAD_BYTES
    {
        return Err(NetcodeError::PayloadAboveLimit);
    }

    let packet = Packet::Payload(payload);
    let len = encode_connection_packet(&packet, buffer, protocol_id, client.sequence, &client.send_key)?;

    client.sequence += 1;
    client.last_packet_send_time = current_time;

    Ok((client.addr, &mut buffer[..len]))
}

#[cfg(test)]
mod tests {
    use crate::{client::NetcodeClient, token::ConnectToken, ClientAuthentication};

    use super::*;

    const TEST_KEY: &[u8; NETCODE_KEY_BYTES] = b"an example very very secret key."; // 32-bytes
    const TEST_PROTOCOL_ID: u64 = 7;

    fn new_server() -> NetcodeServer {
        let config = ServerConfig {
            current_time: Duration::ZERO,
            max_clients: 16,
            protocol_id: TEST_PROTOCOL_ID,
            public_addresses: vec!["127.0.0.1:5000".parse().unwrap()],
            authentication: ServerAuthentication::Secure { private_key: *TEST_KEY },
        };
        NetcodeServer::new(config)
    }

    #[test]
    fn server_connection() {
        let mut server = new_server();
        let current_time = Duration::from_micros(1);
        server.update(current_time);

        let server_addresses: Vec<SocketAddr> = server.addresses();
        let user_data = generate_random_bytes();
        let expire_seconds = 3;
        let client_id = 4;
        let timeout_seconds = 5;
        let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let connect_token = ConnectToken::generate(
            current_time,
            TEST_PROTOCOL_ID,
            expire_seconds,
            client_id,
            timeout_seconds,
            server_addresses,
            Some(&user_data),
            TEST_KEY,
        )
        .unwrap();

        let original_token = connect_token.clone();
        let client_auth = ClientAuthentication::Secure { connect_token };
        let mut client = NetcodeClient::new(current_time, client_auth).unwrap();
        let (client_packet, _) = client.update(Duration::ZERO).unwrap();

        let result = server.process_packet(client_addr, client_packet);
        assert!(matches!(result, ServerResult::PacketToSend { .. }));
        match result {
            ServerResult::PacketToSend { payload, .. } => client.process_packet(payload),
            _ => unreachable!(),
        };

        assert!(!client.is_connected());
        let (client_packet, _) = client.update(Duration::ZERO).unwrap();
        let result = server.process_packet(client_addr, client_packet);

        match result {
            ServerResult::ClientConnected {
                client_id: r_id,
                user_data: r_data,
                ..
            } => {
                assert_eq!(client_id, r_id);
                assert_eq!(user_data, *r_data);
            }
            _ => unreachable!(),
        };

        assert!(!client.is_connected());

        server.update(NETCODE_SEND_RATE);

        let payload = [7u8; 300];
        server.generate_payload_packet(client_id, &payload).unwrap();

        match server.update_client(client_id)
        {
            ServerResult::PacketToSend { payload, .. } => {
                client.process_packet(payload);
            }
            _ => unreachable!()
        }

        let (_, packet) = client.generate_payload_packet(&payload).unwrap();

        assert!(matches!(server.process_packet(client_addr, packet), ServerResult::Payload { .. }));

        assert!(client.is_connected());

        for _ in 0..3 {
            let payload = [7u8; 300];
            let (_, packet) = server.generate_payload_packet(client_id, &payload).unwrap();
            let result_payload = client.process_packet(packet).unwrap();
            assert_eq!(payload, result_payload);
        }

        let result = server.update_client(client_id);
        assert_eq!(result, ServerResult::None);
        server.update(NETCODE_SEND_RATE);

        let result = server.update_client(client_id);
        match result {
            ServerResult::PacketToSend { payload, .. } => {
                assert!(client.process_packet(payload).is_none());
            }
            _ => unreachable!(),
        }

        let client_payload = [2u8; 300];
        let (_, packet) = client.generate_payload_packet(&client_payload).unwrap();

        match server.process_packet(client_addr, packet) {
            ServerResult::Payload { client_id: id, payload } => {
                assert_eq!(id, client_id);
                assert_eq!(client_payload, payload);
            }
            _ => unreachable!(),
        }

        assert!(server.is_client_connected(client_id));
        let result = server.disconnect(client_id);
        match result {
            ServerResult::ClientDisconnected {
                payload: Some(payload), ..
            } => {
                assert!(client.is_connected());
                assert!(client.process_packet(payload).is_none());
                assert!(!client.is_connected());
            }
            _ => unreachable!(),
        }

        assert!(!server.is_client_connected(client_id));

        let packet = Packet::connection_request_from_token(&original_token, generate_random_bytes());
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let len = packet.encode(&mut buffer, TEST_PROTOCOL_ID, None).unwrap();

        assert!(matches!(server.process_packet(client_addr, &mut buffer[..len]), ServerResult::None));
        assert!(!server.is_client_connected(client_id));
    }

    #[test]
    fn connect_token_already_used() {
        let mut server = new_server();

        let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();
        let mac = generate_random_bytes();

        let mut connect_token = ConnectTokenEntry {
            address: client_addr,
            client_salt: generate_random_bytes(),
            expire_timestamp: 60,
            consumed: false
        };
        // Allow first entry
        assert!(server.find_or_add_connect_token_entry(mac, connect_token));
        // Allow same token with the same address
        assert!(server.find_or_add_connect_token_entry(mac, connect_token));

        let mut different_attempt = connect_token;
        different_attempt.client_salt[0] ^= 1;

        assert!(!server.find_or_add_connect_token_entry(mac, different_attempt));

        connect_token.address = "127.0.0.1:3001".parse().unwrap();

        // Don't allow same token with different address
        assert!(!server.find_or_add_connect_token_entry(mac, connect_token));
    }

    #[test]
    fn connect_token_server_restart()
    {
        let mut server = NetcodeServer::new(ServerConfig {
            current_time: Duration::from_micros(1_500_000),
            max_clients: 16,
            protocol_id: TEST_PROTOCOL_ID,
            public_addresses: vec!["127.0.0.1:5000".parse().unwrap()],
            authentication: ServerAuthentication::Secure { private_key: *TEST_KEY }
        });

        server.update(Duration::from_micros(1));

        let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();

        for (timestamp, accepted) in [(1_499_999, false), (1_500_000, false), (1_500_001, true)]
        {
            let token = ConnectToken::generate(
                Duration::from_micros(timestamp), TEST_PROTOCOL_ID, 60, 4,
                5, server.addresses(), None, TEST_KEY
            ).unwrap();

            let packet = Packet::connection_request_from_token(&token, generate_random_bytes());
            let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
            let len = packet.encode(&mut buffer, TEST_PROTOCOL_ID, None).unwrap();

            let result = server.process_packet_internal(client_addr, &mut buffer[..len]);

            if accepted
            {
                assert!(matches!(result, Ok(ServerResult::PacketToSend { .. })));
            }
            else
            {
                assert!(matches!(result, Err(NetcodeError::Expired)));
            }
        }
    }

    #[test]
    fn connect_token_history_capacity()
    {
        let mut server = new_server();

        server.set_max_connect_token_entries(1);

        let entry = ConnectTokenEntry {
            address: "127.0.0.1:3000".parse().unwrap(),
            client_salt: generate_random_bytes(),
            expire_timestamp: 60,
            consumed: false
        };

        let first_mac = [1u8; NETCODE_MAC_BYTES];
        let second_mac = [2u8; NETCODE_MAC_BYTES];

        assert!(server.find_or_add_connect_token_entry(first_mac, entry));
        assert!(!server.find_or_add_connect_token_entry(second_mac, entry));
        assert!(server.connect_token_entries.contains_key(&first_mac));

        server.update(Duration::from_secs(59));

        assert!(!server.find_or_add_connect_token_entry(second_mac, entry));

        server.update(Duration::from_secs(1));

        assert!(!server.connect_token_entries.contains_key(&first_mac));

        let next_entry = ConnectTokenEntry {
            expire_timestamp: 120,
            ..entry
        };

        assert!(server.find_or_add_connect_token_entry(second_mac, next_entry));
    }

    #[test]
    fn pending_connection_termination()
    {
        for cancelled in [false, true]
        {
            let mut server = new_server();
            let current_time = Duration::from_micros(1);
            server.update(current_time);

            let client_addr: SocketAddr = "127.0.0.1:3000".parse().unwrap();

            let connect_token = ConnectToken::generate(
                current_time, TEST_PROTOCOL_ID, 60, 4,
                5, server.addresses(), None, TEST_KEY
            ).unwrap();

            let authentication = ClientAuthentication::Secure { connect_token };
            let mut client = NetcodeClient::new(current_time, authentication).unwrap();

            let (packet, _) = client.update(Duration::ZERO).unwrap();
            let request = packet.to_vec();

            match server.process_packet(client_addr, packet)
            {
                ServerResult::PacketToSend { payload, .. } => {
                    client.process_packet(payload);
                }
                _ => unreachable!()
            }

            assert!(server.pending_clients.contains_key(&client_addr));

            if cancelled
            {
                let (_, packet) = client.disconnect().unwrap();

                assert!(matches!(server.process_packet(client_addr, packet), ServerResult::None));
            }
            else
            {
                server.update(Duration::from_secs(5));
            }

            assert!(!server.pending_clients.contains_key(&client_addr));

            let mut request = request;

            assert!(matches!(server.process_packet(client_addr, &mut request), ServerResult::None));
            assert!(!server.pending_clients.contains_key(&client_addr));
        }
    }
}
