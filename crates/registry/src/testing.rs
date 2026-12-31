// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A registry address nothing answers on, for tests of what a client does when a registry is down.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};

/// A loopback address that refuses every connection while this lives.
///
/// Its port is that of one end of a loopback connection this holds: no socket listens on it, so Linux and macOS reset
/// a connection to it, and while it is in use no bind on port 0 gets it. The port of a listener let go of is free to
/// the next such bind, a server of a test running beside included, which then answers. A socket bound and never
/// listening would hold the port too, but macOS drops what is sent to it: a connection waits out its timeout.
pub struct ClosedPort {
    _ends: (TcpStream, TcpStream),
    address: SocketAddr,
}

impl ClosedPort {
    /// Holds a loopback port nothing listens on.
    ///
    /// # Panics
    ///
    /// When the loopback connection cannot be made.
    #[must_use]
    pub fn hold() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("a loopback listener");
        let near = TcpStream::connect(listener.local_addr().expect("the listener's address"))
            .expect("a loopback connection");
        let (far, _) = listener.accept().expect("the connection accepted");
        let address = near.local_addr().expect("the connection's address");
        Self {
            _ends: (near, far),
            address,
        }
    }

    /// The address, as an endpoint's authority takes it.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn a_closed_port_refuses_connections_at_once_and_no_bind_on_port_0_takes_it() {
        let closed = ClosedPort::hold();
        let address = closed.address();
        let started = Instant::now();
        for _ in 0..10 {
            let refused = TcpStream::connect_timeout(&address, Duration::from_secs(5)).unwrap_err();
            assert_eq!(refused.kind(), ErrorKind::ConnectionRefused, "{refused}");
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        let listeners: Vec<_> = (0..100)
            .map(|_| TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap())
            .collect();
        assert!(
            listeners
                .iter()
                .all(|listener| listener.local_addr().unwrap() != address)
        );
    }
}
