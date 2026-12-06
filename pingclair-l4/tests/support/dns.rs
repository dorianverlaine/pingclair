// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🧪 A controlled DNS peer shared by dependency and runtime contract tests.

use hickory_resolver::proto::op::{Message, OpCode};
use hickory_resolver::proto::rr::{
    Name, RData, Record, RecordType,
    rdata::{A, AAAA},
};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;

pub struct Dns {
    pub address: SocketAddr,
    pub queries: Arc<Mutex<Vec<(Name, RecordType)>>>,
    task: JoinHandle<()>,
}

impl Dns {
    fn spawn(
        socket: UdpSocket,
        address: SocketAddr,
        reply: impl Fn(&Message) -> Message + Send + 'static,
    ) -> Self {
        let queries = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&queries);
        let task = tokio::spawn(async move {
            let mut wire = [0; 65535];
            loop {
                let (length, peer) = socket.recv_from(&mut wire).await.unwrap();
                let query = Message::from_vec(&wire[..length]).unwrap();
                seen.lock().unwrap().push((
                    query.queries[0].name().clone(),
                    query.queries[0].query_type(),
                ));
                socket
                    .send_to(&reply(&query).to_vec().unwrap(), peer)
                    .await
                    .unwrap();
            }
        });
        Self {
            address,
            queries,
            task,
        }
    }

    pub async fn new(reply: impl Fn(&Message) -> Message + Send + 'static) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        Self::spawn(socket, address, reply)
    }

    /// 🧷 Binds an aligned TCP+UDP loopback pair before spawning the UDP task.
    ///
    /// 📌 Binding TCP first and retrying UDP across up to 64 attempts eliminates
    /// both the independent-port-table `AddrInUse` race and spurious retired
    /// tasks inflating `num_alive_tasks` in cancellation assertions.
    pub async fn with_tcp(
        reply: impl Fn(&Message) -> Message + Send + 'static,
    ) -> (Self, TcpListener) {
        for _ in 0..64 {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = tcp.local_addr().unwrap();
            if let Ok(socket) = UdpSocket::bind(address).await {
                return (Self::spawn(socket, address, reply), tcp);
            }
        }
        panic!("no loopback port was free on both TCP and UDP after 64 attempts");
    }
}

impl Drop for Dns {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn response(query: &Message) -> Message {
    let mut reply = Message::response(query.id, OpCode::Query);
    reply.metadata.recursion_desired = query.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.add_queries(query.queries.clone());
    reply
}

pub fn address(reply: &mut Message, name: Name, ttl: u32, kind: RecordType) {
    let data = match kind {
        RecordType::A => RData::A(A(Ipv4Addr::new(203, 0, 113, 10))),
        RecordType::AAAA => RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        _ => panic!("unexpected address family"),
    };
    reply.add_answer(Record::from_rdata(name, ttl, data));
}

pub async fn tcp_query(stream: &mut TcpStream) -> Message {
    let length = stream.read_u16().await.unwrap();
    let mut wire = vec![0; usize::from(length)];
    stream.read_exact(&mut wire).await.unwrap();
    Message::from_vec(&wire).unwrap()
}

/// 🧷 A fixture that answers over UDP **and** holds the TCP side of the same
/// address, which is what the truncated-answer path needs.
pub async fn truncated_dns() -> (Dns, TcpListener) {
    Dns::with_tcp(|query| {
        let mut reply = response(query);
        reply.metadata.truncation = true;
        reply
    })
    .await
}
