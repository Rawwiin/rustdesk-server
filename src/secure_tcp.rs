use hbb_common::{
    anyhow::Context as _,
    bail,
    bytes::Bytes,
    protobuf::Message as _,
    rendezvous_proto::{rendezvous_message, KeyExchange, RendezvousMessage},
    tcp::{Encrypt, FramedStream},
    timeout, ResultType,
};
use sodiumoxide::crypto::{box_, sign};

// secure_tcp 客户端连接后会先等待服务端 KeyExchange；老客户端会立即发送明文首帧。
// 500ms 足够覆盖正常网络抖动，又不会明显拖慢新客户端握手。
const PROBE_TIMEOUT_MS: u64 = 500;
const HANDSHAKE_TIMEOUT_MS: u64 = 10_000;

/// Returns true when the accepted TCP connection stays silent long enough to be a secure_tcp client.
pub async fn is_secure_client(stream: &hbb_common::tokio::net::TcpStream) -> bool {
    let mut buf = [0u8; 1];
    match timeout(PROBE_TIMEOUT_MS, stream.peek(&mut buf)).await {
        Ok(_) => false,
        Err(_) => true,
    }
}

/// Performs the server side of the legacy KX v0 key exchange used by current RustDesk clients.
pub async fn handshake(stream: &mut FramedStream, sk: &sign::SecretKey) -> ResultType<()> {
    let (our_pk, our_sk) = box_::gen_keypair();
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_key_exchange(KeyExchange {
        keys: vec![Bytes::from(sign::sign(&our_pk.0, sk))],
        ..Default::default()
    });
    stream.send(&msg_out).await?;

    let frame = match stream.next_timeout(HANDSHAKE_TIMEOUT_MS).await {
        Some(Ok(frame)) => frame,
        Some(Err(err)) => bail!("读取客户端 KeyExchange 响应失败: {err}"),
        None => bail!("等待客户端 KeyExchange 响应超时或连接关闭"),
    };
    let msg_in = RendezvousMessage::parse_from_bytes(&frame)
        .context("客户端 KeyExchange 响应不是有效 RendezvousMessage")?;
    let exchange = match msg_in.union {
        Some(rendezvous_message::Union::KeyExchange(exchange)) => exchange,
        _ => bail!("客户端首个 secure_tcp 消息不是 KeyExchange"),
    };
    if exchange.keys.len() != 2 {
        bail!(
            "KeyExchange 响应应包含客户端临时公钥和密封对称密钥两项，实际为 {} 项",
            exchange.keys.len()
        );
    }

    let shared_key = Encrypt::decode(
        exchange.keys[1].as_ref(),
        exchange.keys[0].as_ref(),
        &our_sk,
    )
    .context("解开客户端密封的对称会话密钥失败")?;
    stream.set_key(shared_key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{
        rendezvous_proto::{rendezvous_message, TestNatRequest, TestNatResponse},
        sodiumoxide::crypto::secretbox,
        tokio::net::{TcpListener, TcpStream},
    };

    #[test]
    fn secure_handshake_roundtrip() {
        let runtime = hbb_common::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let (server_pk, server_sk) = sign::gen_keypair();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let server_addr = listener.local_addr().unwrap();
            let client_io = TcpStream::connect(server_addr).await.unwrap();
            let (server_io, _) = listener.accept().await.unwrap();
            let client_local_addr = client_io.local_addr().unwrap();
            let server_local_addr = server_io.local_addr().unwrap();
            let mut client = FramedStream::from(client_io, client_local_addr);
            let mut server = FramedStream::from(server_io, server_local_addr);

            let server_handshake = handshake(&mut server, &server_sk);
            let client_handshake = async {
                let offer = client.next_timeout(1000).await.unwrap().unwrap();
                let offer = RendezvousMessage::parse_from_bytes(&offer).unwrap();
                let Some(rendezvous_message::Union::KeyExchange(exchange)) = offer.union else {
                    panic!("expected KeyExchange offer");
                };
                assert_eq!(exchange.keys.len(), 1);
                let signed_their_pk = sign::verify(&exchange.keys[0], &server_pk).unwrap();
                let mut their_pk = [0u8; 32];
                their_pk.copy_from_slice(&signed_their_pk);

                let (client_pk, client_sk) = box_::gen_keypair();
                let symmetric = [7u8; secretbox::KEYBYTES];
                let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
                let sealed = box_::seal(&symmetric, &nonce, &box_::PublicKey(their_pk), &client_sk);
                let mut response = RendezvousMessage::new();
                response.set_key_exchange(KeyExchange {
                    keys: vec![Bytes::copy_from_slice(&client_pk.0), Bytes::from(sealed)],
                    ..Default::default()
                });
                client.send(&response).await.unwrap();
                client.set_key(secretbox::Key::from_slice(&symmetric).unwrap());

                let mut request = RendezvousMessage::new();
                request.set_test_nat_request(TestNatRequest {
                    serial: 7,
                    ..Default::default()
                });
                client.send(&request).await.unwrap();
            };

            let (server_result, _) =
                hbb_common::futures::future::join(server_handshake, client_handshake).await;
            server_result.unwrap();

            let request = server.next_timeout(1000).await.unwrap().unwrap();
            let request = RendezvousMessage::parse_from_bytes(&request).unwrap();
            assert!(matches!(
                request.union,
                Some(rendezvous_message::Union::TestNatRequest(_))
            ));

            let mut response = RendezvousMessage::new();
            response.set_test_nat_response(TestNatResponse {
                port: 12345,
                ..Default::default()
            });
            server.send(&response).await.unwrap();
            let response = client.next_timeout(1000).await.unwrap().unwrap();
            let response = RendezvousMessage::parse_from_bytes(&response).unwrap();
            assert!(matches!(
                response.union,
                Some(rendezvous_message::Union::TestNatResponse(_))
            ));
        });
    }
}
