use std::io::{self, Cursor, Write};

use crate::crypto::{dencrypted_in_place, encrypt_in_place};
use crate::replay_protection::ReplayProtection;
use crate::token::ConnectToken;
use crate::{
    serialize::*, NetcodeError, NETCODE_CHALLENGE_TOKEN_BYTES, NETCODE_CONNECT_TOKEN_PRIVATE_BYTES, NETCODE_CONNECT_TOKEN_XNONCE_BYTES,
    NETCODE_KEY_BYTES, NETCODE_MAC_BYTES,
};
use crate::{NETCODE_USER_DATA_BYTES, NETCODE_VERSION_INFO};

#[derive(Debug)]
#[repr(u8)]
pub enum PacketType {
    ConnectionRequest = 0,
    ConnectionDenied = 1,
    Challenge = 2,
    Response = 3,
    KeepAlive = 4,
    Payload = 5,
    Disconnect = 6,
}

#[derive(Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)] // TODO: Consider boxing types
pub enum Packet<'a> {
    ConnectionRequest {
        version_info: [u8; 13], // "NETCODE 1.02" ASCII with null terminator.
        protocol_id: u64,
        expire_timestamp: u64,
        xnonce: [u8; NETCODE_CONNECT_TOKEN_XNONCE_BYTES],
        data: [u8; NETCODE_CONNECT_TOKEN_PRIVATE_BYTES],
        client_salt: [u8; 8]
    },
    ConnectionDenied { server_nonce: [u8; 8] },
    Challenge {
        server_nonce: [u8; 8],
        token_sequence: u64,
        token_data: [u8; NETCODE_CHALLENGE_TOKEN_BYTES], // encrypted ChallengeToken
    },
    Response {
        token_sequence: u64,
        token_data: [u8; NETCODE_CHALLENGE_TOKEN_BYTES], // encrypted ChallengeToken
    },
    KeepAlive {
        client_index: u32,
        max_clients: u32,
    },
    Payload(&'a [u8]),
    Disconnect,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ChallengeToken {
    pub client_id: u64,
    pub user_data: [u8; 256],
}

impl PacketType {
    fn from_u8(value: u8) -> Result<Self, NetcodeError> {
        use PacketType::*;

        let packet_type = match value {
            0 => ConnectionRequest,
            1 => ConnectionDenied,
            2 => Challenge,
            3 => Response,
            4 => KeepAlive,
            5 => Payload,
            6 => Disconnect,
            _ => return Err(NetcodeError::InvalidPacketType),
        };
        Ok(packet_type)
    }

    fn apply_replay_protection(&self) -> bool {
        use PacketType::*;

        matches!(self, KeepAlive | Payload | Disconnect)
    }
}

impl<'a> Packet<'a> {
    pub fn packet_type(&self) -> PacketType {
        match self {
            Packet::ConnectionRequest { .. } => PacketType::ConnectionRequest,
            Packet::ConnectionDenied { .. } => PacketType::ConnectionDenied,
            Packet::Challenge { .. } => PacketType::Challenge,
            Packet::Response { .. } => PacketType::Response,
            Packet::KeepAlive { .. } => PacketType::KeepAlive,
            Packet::Payload { .. } => PacketType::Payload,
            Packet::Disconnect => PacketType::Disconnect,
        }
    }

    pub fn id(&self) -> u8 {
        self.packet_type() as u8
    }

    pub fn connection_request_from_token(connect_token: &ConnectToken, client_salt: [u8; 8]) -> Self {
        Packet::ConnectionRequest {
            xnonce: connect_token.xnonce,
            version_info: *NETCODE_VERSION_INFO,
            protocol_id: connect_token.protocol_id,
            expire_timestamp: connect_token.expire_timestamp,
            data: connect_token.private_data,
            client_salt
        }
    }

    pub fn generate_challenge(client_id: u64, user_data: &[u8; NETCODE_USER_DATA_BYTES], challenge_sequence: u64,
        challenge_key: &[u8; NETCODE_KEY_BYTES], server_nonce: [u8; 8], token_mac: &[u8; NETCODE_MAC_BYTES]) -> Result<Self, NetcodeError>
    {
        let token = ChallengeToken::new(client_id, user_data);
        let mut buffer = [0u8; NETCODE_CHALLENGE_TOKEN_BYTES];
        token.write(&mut Cursor::new(&mut buffer[..]))?;
        encrypt_in_place(&mut buffer, challenge_sequence, challenge_key, token_mac)?;

        Ok(Packet::Challenge {
            server_nonce,
            token_sequence: challenge_sequence,
            token_data: buffer,
        })
    }

    fn write(&self, writer: &mut impl io::Write) -> Result<(), io::Error> {
        match self {
            Packet::ConnectionRequest {
                version_info,
                protocol_id,
                expire_timestamp,
                xnonce,
                data,
                client_salt
            } => {
                writer.write_all(version_info)?;
                writer.write_all(&protocol_id.to_le_bytes())?;
                writer.write_all(&expire_timestamp.to_le_bytes())?;
                writer.write_all(xnonce)?;
                writer.write_all(data)?;
                writer.write_all(client_salt)?;
            }
            Packet::Challenge {
                token_data,
                token_sequence,
                ..
            }
            | Packet::Response {
                token_data,
                token_sequence,
            } => {
                writer.write_all(&token_sequence.to_le_bytes())?;
                writer.write_all(token_data)?;
            }
            Packet::KeepAlive { max_clients, client_index } => {
                writer.write_all(&client_index.to_le_bytes())?;
                writer.write_all(&max_clients.to_le_bytes())?;
            }
            Packet::Payload(p) => {
                writer.write_all(p)?;
            }
            Packet::ConnectionDenied { .. } | Packet::Disconnect => {}
        }

        Ok(())
    }

    fn read(packet_type: PacketType, src: &'a [u8], server_nonce: Option<[u8; 8]>) -> Result<Self, io::Error>
    {
        if matches!(packet_type, PacketType::Payload) {
            return Ok(Packet::Payload(src));
        }

        let src = &mut Cursor::new(src);

        match packet_type {
            PacketType::ConnectionRequest => {
                let version_info = read_bytes(src)?;
                let protocol_id = read_u64(src)?;
                let expire_timestamp = read_u64(src)?;
                let xnonce = read_bytes(src)?;
                let token_data = read_bytes(src)?;
                let client_salt = read_bytes(src)?;

                Ok(Packet::ConnectionRequest {
                    version_info,
                    protocol_id,
                    expire_timestamp,
                    xnonce,
                    data: token_data,
                    client_salt
                })
            }
            PacketType::Challenge => {
                let token_sequence = read_u64(src)?;
                let token_data = read_bytes(src)?;

                Ok(Packet::Challenge {
                    server_nonce: server_nonce.ok_or(io::ErrorKind::InvalidData)?,
                    token_data,
                    token_sequence,
                })
            }
            PacketType::Response => {
                let token_sequence = read_u64(src)?;
                let token_data = read_bytes(src)?;

                Ok(Packet::Response {
                    token_data,
                    token_sequence,
                })
            }
            PacketType::KeepAlive => {
                let client_index = read_u32(src)?;
                let max_clients = read_u32(src)?;

                Ok(Packet::KeepAlive { client_index, max_clients })
            }
            PacketType::ConnectionDenied => Ok(Packet::ConnectionDenied {
                server_nonce: server_nonce.ok_or(io::ErrorKind::InvalidData)?
            }),
            PacketType::Disconnect => Ok(Packet::Disconnect),
            PacketType::Payload => unreachable!(),
        }
    }

    pub fn encode(&self, buffer: &mut [u8], protocol_id: u64, crypto_info: Option<(u64, &[u8; 32])>) -> Result<usize, NetcodeError> {
        if matches!(self, Packet::ConnectionRequest { .. }) {
            let mut writer = io::Cursor::new(buffer);
            let prefix_byte = 0u8;
            writer.write_all(&prefix_byte.to_le_bytes())?;

            self.write(&mut writer)?;
            Ok(writer.position() as usize)
        } else if let Some((sequence, private_key)) = crypto_info {
            if sequence == u64::MAX {
                return Err(NetcodeError::DuplicatedSequence)
            }

            let server_nonce = match self {
                Packet::ConnectionDenied { server_nonce } | Packet::Challenge { server_nonce, .. } => Some(server_nonce),
                _ => None
            };

            let (start, end, aad, aad_len) = {
                let mut writer = io::Cursor::new(&mut *buffer);
                let prefix_byte = {
                    let prefix_byte = encode_prefix(self.id(), sequence);
                    writer.write_all(&prefix_byte.to_le_bytes())?;
                    write_sequence(&mut writer, sequence)?;
                    prefix_byte
                };

                if let Some(server_nonce) = server_nonce {
                    writer.write_all(server_nonce)?;
                }

                let start = writer.position() as usize;
                self.write(&mut writer)?;

                let (additional_data, aad_len) = get_additional_data(prefix_byte, protocol_id, server_nonce);
                (start, writer.position() as usize, additional_data, aad_len)
            };
            if buffer.len() < end + NETCODE_MAC_BYTES {
                return Err(NetcodeError::IoError(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "buffer too small to encode with encryption tag",
                )));
            }

            encrypt_in_place(&mut buffer[start..end + NETCODE_MAC_BYTES], sequence, private_key, &aad[..aad_len])?;
            Ok(end + NETCODE_MAC_BYTES)
        } else {
            Err(NetcodeError::UnavailablePrivateKey)
        }
    }

    pub fn decode(buffer: &'a mut [u8], protocol_id: u64, private_key: Option<&[u8; 32]>, replay_protection: Option<&mut ReplayProtection>) -> Result<(u64, Self), NetcodeError> 
    {
        if buffer.len() < 2 + NETCODE_MAC_BYTES {
            return Err(NetcodeError::PacketTooSmall);
        }

        let prefix_byte = buffer[0];
        let (packet_type, sequence_len) = decode_prefix(prefix_byte);
        let packet_type = PacketType::from_u8(packet_type)?;

        if matches!(packet_type, PacketType::ConnectionRequest) {
            if prefix_byte != 0 || buffer.len() != 1086 {
                return Err(io::Error::from(io::ErrorKind::InvalidData).into());
            }

            return Ok((0, Packet::read(packet_type, &buffer[1..], None)?));
        }

        if !(1..=8).contains(&sequence_len) {
            return Err(NetcodeError::InvalidPacketType);
        }

        let private_key = private_key.ok_or(NetcodeError::UnavailablePrivateKey)?;
        let server_nonce = Self::server_nonce_from_header(buffer)?;
        let header_len = 1 + sequence_len + if server_nonce.is_some() { 8 } else { 0 };

        if buffer.len() < header_len + NETCODE_MAC_BYTES {
            return Err(NetcodeError::PacketTooSmall);
        }

        let sequence = read_sequence(&mut &buffer[1..1 + sequence_len], sequence_len)?;

        if sequence == u64::MAX {
            return Err(NetcodeError::DuplicatedSequence);
        }

        if let Some(ref replay_protection) = replay_protection {
            if packet_type.apply_replay_protection() && replay_protection.already_received(sequence) {
                return Err(NetcodeError::DuplicatedSequence);
            }
        }

        let (aad, aad_len) = get_additional_data(prefix_byte, protocol_id, server_nonce.as_ref());

        dencrypted_in_place(&mut buffer[header_len..], sequence, private_key, &aad[..aad_len])?;

        let payload_len = buffer.len() - header_len - NETCODE_MAC_BYTES;

        let valid_length = match packet_type {
            PacketType::ConnectionDenied | PacketType::Disconnect => payload_len == 0,
            PacketType::Challenge | PacketType::Response => payload_len == 8 + NETCODE_CHALLENGE_TOKEN_BYTES,
            PacketType::KeepAlive => payload_len == 8,
            PacketType::Payload => (1..=crate::NETCODE_MAX_PAYLOAD_BYTES).contains(&payload_len),
            PacketType::ConnectionRequest => false
        };

        if !valid_length {
            return Err(io::Error::from(io::ErrorKind::InvalidData).into());
        }

        if let Some(replay_protection) = replay_protection {
            if packet_type.apply_replay_protection() {
                replay_protection.advance_sequence(sequence);
            }
        }

        let packet = Packet::read(packet_type, &buffer[header_len..buffer.len() - NETCODE_MAC_BYTES], server_nonce)?;

        Ok((sequence, packet))
    }

    pub fn server_nonce_from_header(buffer: &[u8]) -> Result<Option<[u8; 8]>, NetcodeError>
    {
        let prefix = *buffer.first().ok_or(NetcodeError::PacketTooSmall)?;
        let (packet_type, sequence_len) = decode_prefix(prefix);
        let packet_type = PacketType::from_u8(packet_type)?;

        if !matches!(packet_type, PacketType::ConnectionDenied | PacketType::Challenge) {
            return Ok(None);
        }

        if !(1..=8).contains(&sequence_len) {
            return Err(NetcodeError::InvalidPacketType);
        }

        let start = 1 + sequence_len;
        let nonce = buffer.get(start..start + 8).ok_or(NetcodeError::PacketTooSmall)?;

        Ok(Some(nonce.try_into().unwrap()))
    }
}

impl ChallengeToken {
    pub fn new(client_id: u64, user_data: &[u8; NETCODE_USER_DATA_BYTES]) -> Self {
        Self {
            client_id,
            user_data: *user_data,
        }
    }

    fn read(src: &mut impl io::Read) -> Result<Self, io::Error> {
        let client_id = read_u64(src)?;
        let user_data: [u8; NETCODE_USER_DATA_BYTES] = read_bytes(src)?;

        Ok(Self { client_id, user_data })
    }

    fn write(&self, out: &mut impl io::Write) -> Result<(), io::Error> {
        out.write_all(&self.client_id.to_le_bytes())?;
        out.write_all(&self.user_data)?;

        Ok(())
    }

    pub fn decode(token_data: [u8; NETCODE_CHALLENGE_TOKEN_BYTES], token_sequence: u64, 
        challenge_key: &[u8; NETCODE_KEY_BYTES], token_mac: &[u8; NETCODE_MAC_BYTES]) -> Result<ChallengeToken, NetcodeError> 
    {
        let mut decoded = [0u8; NETCODE_CHALLENGE_TOKEN_BYTES];
        decoded.copy_from_slice(&token_data);
        dencrypted_in_place(&mut decoded, token_sequence, challenge_key, token_mac)?;

        Ok(ChallengeToken::read(&mut Cursor::new(&mut decoded))?)
    }
}

fn get_additional_data(prefix: u8, protocol_id: u64, server_nonce: Option<&[u8; 8]>) -> ([u8; 30], usize)
{
    let mut buffer = [0; 30];
    buffer[..13].copy_from_slice(NETCODE_VERSION_INFO);
    buffer[13..21].copy_from_slice(&protocol_id.to_le_bytes());
    buffer[21] = prefix;

    if let Some(server_nonce) = server_nonce {
        buffer[22..30].copy_from_slice(server_nonce);
        (buffer, 30)
    } else {
        (buffer, 22)
    }
}

fn decode_prefix(value: u8) -> (u8, usize) {
    ((value & 0xF), (value >> 4) as usize)
}

fn encode_prefix(value: u8, sequence: u64) -> u8 {
    value | ((sequence_bytes_required(sequence) as u8) << 4)
}

fn sequence_bytes_required(sequence: u64) -> usize {
    let mut mask: u64 = 0xFF00_0000_0000_0000;
    for i in 0..8 {
        if (sequence & mask) != 0x00 {
            return 8 - i;
        }

        mask >>= 8;
    }

    1
}

fn write_sequence(out: &mut impl io::Write, seq: u64) -> Result<usize, io::Error> {
    let len = sequence_bytes_required(seq);
    let sequence_scratch = seq.to_le_bytes();
    out.write(&sequence_scratch[..len])
}

fn read_sequence(source: &mut impl io::Read, len: usize) -> Result<u64, io::Error> {
    let mut seq_scratch = [0; 8];
    source.read_exact(&mut seq_scratch[0..len])?;
    Ok(u64::from_le_bytes(seq_scratch))
}

#[cfg(test)]
mod tests {
    use crate::{crypto::generate_random_bytes, NETCODE_MAX_PACKET_BYTES, NETCODE_MAX_PAYLOAD_BYTES};

    use super::*;

    #[test]
    fn connection_request_serialization() {
        let connection_request = Packet::ConnectionRequest {
            xnonce: generate_random_bytes(),
            version_info: [0; 13], // "NETCODE 1.02" ASCII with null terminator.
            protocol_id: 1,
            expire_timestamp: 3,
            data: [5; 1024],
            client_salt: generate_random_bytes()
        };
        let mut buffer = Vec::new();
        connection_request.write(&mut buffer).unwrap();
        let deserialized = Packet::read(PacketType::ConnectionRequest, &buffer, None).unwrap();

        assert_eq!(deserialized, connection_request);
    }

    #[test]
    fn connection_challenge_serialization() {
        let server_nonce = generate_random_bytes();

        let connection_challenge = Packet::Challenge {
            server_nonce,
            token_sequence: 0,
            token_data: [1u8; 300],
        };

        let mut buffer = Vec::new();
        connection_challenge.write(&mut buffer).unwrap();
        let deserialized = Packet::read(PacketType::Challenge, buffer.as_slice(), Some(server_nonce)).unwrap();

        assert_eq!(deserialized, connection_challenge);
    }

    #[test]
    fn connection_keep_alive_serialization() {
        let connection_keep_alive = Packet::KeepAlive {
            max_clients: 2,
            client_index: 1,
        };

        let mut buffer = Vec::new();
        connection_keep_alive.write(&mut buffer).unwrap();
        let deserialized = Packet::read(PacketType::KeepAlive, buffer.as_slice(), None).unwrap();

        assert_eq!(deserialized, connection_keep_alive);
    }

    #[test]
    fn prefix_sequence() {
        let packet_type = Packet::Disconnect.id();
        let sequence = 99999;

        let mut buffer = vec![];
        write_sequence(&mut buffer, sequence).unwrap();

        let prefix = encode_prefix(packet_type, sequence);
        let (d_packet_type, sequence_len) = decode_prefix(prefix);
        assert_eq!(packet_type, d_packet_type);
        assert_eq!(buffer.len(), sequence_len);

        let d_sequence = read_sequence(&mut buffer.as_slice(), sequence_len).unwrap();

        assert_eq!(sequence, d_sequence);
    }

    #[test]
    fn encrypt_decrypt_disconnect_packet() {
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let key = b"an example very very secret key."; // 32-bytes
        let packet = Packet::Disconnect;
        let protocol_id = 12;
        let sequence = 1;
        let len = packet.encode(&mut buffer, protocol_id, Some((sequence, key))).unwrap();
        let (d_sequence, d_packet) = Packet::decode(&mut buffer[..len], protocol_id, Some(key), None).unwrap();
        assert_eq!(sequence, d_sequence);
        assert_eq!(packet, d_packet);
    }

    #[test]
    fn encrypt_decrypt_denied_packet() {
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let key = b"an example very very secret key."; // 32-bytes
        let packet = Packet::ConnectionDenied {
            server_nonce: generate_random_bytes()
        };
        let protocol_id = 12;
        let sequence = 2;
        let len = packet.encode(&mut buffer, protocol_id, Some((sequence, key))).unwrap();
        let (d_sequence, d_packet) = Packet::decode(&mut buffer[..len], protocol_id, Some(key), None).unwrap();
        assert_eq!(sequence, d_sequence);
        assert_eq!(packet, d_packet);
    }

    #[test]
    fn encrypt_decrypt_payload_packet() {
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let payload = vec![7u8; NETCODE_MAX_PAYLOAD_BYTES];
        let key = b"an example very very secret key."; // 32-bytes
        let packet = Packet::Payload(&payload);
        let protocol_id = 12;
        let sequence = 2;
        let len = packet.encode(&mut buffer, protocol_id, Some((sequence, key))).unwrap();
        let (d_sequence, d_packet) = Packet::decode(&mut buffer[..len], protocol_id, Some(key), None).unwrap();
        assert_eq!(sequence, d_sequence);
        match d_packet {
            Packet::Payload(ref p) => assert_eq!(&payload, p),
            _ => unreachable!(),
        }
        assert_eq!(packet, d_packet);
    }

    #[test]
    fn encrypt_decrypt_challenge_token() {
        let client_id = 0;
        let user_data = generate_random_bytes();
        let challenge_key = generate_random_bytes();
        let challenge_sequence = 1;
        let token = ChallengeToken::new(client_id, &user_data);
        let server_nonce = generate_random_bytes();
        let token_mac = generate_random_bytes();
        let packet = Packet::generate_challenge(client_id, &user_data, challenge_sequence, &challenge_key, server_nonce, &token_mac).unwrap();

        match packet {
            Packet::Challenge {
                token_data,
                token_sequence,
                ..
            } => {
                let decoded = ChallengeToken::decode(token_data, token_sequence, &challenge_key, &token_mac).unwrap();
                assert_eq!(decoded, token);

                let mut different_mac = token_mac;
                different_mac[0] ^= 1;

                assert!(ChallengeToken::decode(token_data, token_sequence, &challenge_key, &different_mac).is_err());
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn server_nonce_authentication()
    {
        let mut buffer = [0u8; NETCODE_MAX_PACKET_BYTES];
        let key = [1u8; 32];
        let protocol_id = 12;
        let sequence = 1u64 << 63;

        let packet = Packet::ConnectionDenied {
            server_nonce: [2u8; 8]
        };

        let len = packet.encode(&mut buffer, protocol_id, Some((sequence, &key))).unwrap();
        let mut modified = buffer;

        let (_, sequence_len) = decode_prefix(modified[0]);

        modified[1 + sequence_len] ^= 1;

        assert!(Packet::decode(&mut modified[..len], protocol_id, Some(&key), None).is_err());
        assert!(Packet::decode(&mut buffer[..len], protocol_id, Some(&key), None).is_ok());
    }

    #[test]
    fn malformed_packet_sequence_length()
    {
        let key = [1u8; 32];
        let protocol_id = 12;

        for sequence_len in [0u8, 9, 10, 11, 12, 13, 14, 15]
        {
            let mut buffer = [0u8; 32];

            buffer[0] = Packet::Disconnect.id() | (sequence_len << 4);

            assert!(Packet::decode(&mut buffer, protocol_id, Some(&key), None).is_err());
        }
    }
}
