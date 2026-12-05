/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

use crate::errors;
use crate::statecallback::StateCallback;
use crate::transport::device_selector::{
    DeviceBuildParameters, DeviceID, DeviceSelector, DeviceSelectorEvent,
};
use crate::transport::platform::device::VirtualDeviceParams;
use runloop::RunLoop;
use std::collections::HashMap;
use std::env;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{mpsc::Sender, Arc};
use std::thread;
use std::time::{Duration, Instant};

pub const ADDRS_ENV_VAR: &str = "AUTHENTICATOR_RS_VADDRS";

const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const RETRY_INTERVAL: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_millis(50);

pub fn configured_addrs() -> Vec<String> {
    env::var(ADDRS_ENV_VAR)
        .unwrap_or_default()
        .split(',')
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty())
        .collect()
}

fn try_connect(addr: &str) -> Option<TcpStream> {
    let resolved = match addr.to_socket_addrs() {
        Ok(resolved) => resolved,
        Err(e) => {
            warn!("invalid vaddr {addr:?}: {e}");
            return None;
        }
    };
    for addr in resolved {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => return Some(stream),
            Err(e) => trace!("connecting to {addr} failed: {e}"),
        }
    }
    None
}

struct Monitor<F>
where
    F: Fn(
            DeviceBuildParameters,
            Sender<DeviceSelectorEvent>,
            Sender<crate::StatusUpdate>,
            &dyn Fn() -> bool,
        ) + Sync,
{
    addrs: Vec<String>,
    run_loops: HashMap<DeviceID, RunLoop>,
    new_device_cb: Arc<F>,
    selector_sender: Sender<DeviceSelectorEvent>,
    status_sender: Sender<crate::StatusUpdate>,
}

impl<F> Monitor<F>
where
    F: Fn(
            DeviceBuildParameters,
            Sender<DeviceSelectorEvent>,
            Sender<crate::StatusUpdate>,
            &dyn Fn() -> bool,
        ) + Send
        + Sync
        + 'static,
{
    fn new(
        addrs: Vec<String>,
        new_device_cb: F,
        selector_sender: Sender<DeviceSelectorEvent>,
        status_sender: Sender<crate::StatusUpdate>,
    ) -> Self {
        Self {
            addrs,
            run_loops: HashMap::new(),
            new_device_cb: Arc::new(new_device_cb),
            selector_sender,
            status_sender,
        }
    }

    fn run(&mut self, alive: &dyn Fn() -> bool) {
        debug!("looking for virtual devices at {:?}", self.addrs);

        let mut initial = Vec::new();
        for addr in &self.addrs {
            if let Some(stream) = try_connect(addr) {
                initial.push((addr.clone(), stream));
            }
        }
        let ids = initial.iter().map(|(addr, _)| addr.clone()).collect();
        let mut selector_alive = self
            .selector_sender
            .send(DeviceSelectorEvent::DevicesAdded(ids))
            .is_ok();
        for (addr, stream) in initial {
            self.add_device(addr, stream);
        }

        let mut next_attempt = Instant::now() + RETRY_INTERVAL;
        while alive() {
            let finished: Vec<DeviceID> = self
                .run_loops
                .iter()
                .filter(|(_, runloop)| !runloop.alive())
                .map(|(id, _)| id.clone())
                .collect();
            for id in finished {
                selector_alive &= self.remove_device(&id);
            }

            if selector_alive && Instant::now() >= next_attempt {
                let missing: Vec<String> = self
                    .addrs
                    .iter()
                    .filter(|addr| !self.run_loops.contains_key(*addr))
                    .cloned()
                    .collect();
                for addr in missing {
                    if !alive() {
                        break;
                    }
                    if let Some(stream) = try_connect(&addr) {
                        if self
                            .selector_sender
                            .send(DeviceSelectorEvent::DevicesAdded(vec![addr.clone()]))
                            .is_err()
                        {
                            selector_alive = false;
                            break;
                        }
                        self.add_device(addr, stream);
                    }
                }
                next_attempt = Instant::now() + RETRY_INTERVAL;
            }

            thread::sleep(POLL_INTERVAL);
        }

        self.remove_all_devices();
    }

    fn add_device(&mut self, addr: String, stream: TcpStream) {
        let f = self.new_device_cb.clone();
        let key = addr.clone();
        let selector_sender = self.selector_sender.clone();
        let status_sender = self.status_sender.clone();

        debug!("adding virtual device {addr}");

        let runloop = RunLoop::new(move |alive| {
            if alive() {
                f(
                    VirtualDeviceParams { addr, stream },
                    selector_sender,
                    status_sender,
                    alive,
                );
            }
        });
        if let Ok(runloop) = runloop {
            self.run_loops.insert(key, runloop);
        }
    }

    fn remove_device(&mut self, id: &DeviceID) -> bool {
        let sent = self
            .selector_sender
            .send(DeviceSelectorEvent::DeviceRemoved(id.clone()))
            .is_ok();
        debug!("removing virtual device {id}");
        if let Some(runloop) = self.run_loops.remove(id) {
            runloop.cancel();
        }
        sent
    }

    fn remove_all_devices(&mut self) {
        while !self.run_loops.is_empty() {
            let id = self.run_loops.keys().next().unwrap().clone();
            self.remove_device(&id);
        }
    }
}

pub struct Transaction {
    thread: RunLoop,
    device_selector: DeviceSelector,
}

impl Transaction {
    pub fn new<F, T>(
        timeout: u64,
        callback: StateCallback<crate::Result<T>>,
        status: Sender<crate::StatusUpdate>,
        new_device_cb: F,
    ) -> crate::Result<Self>
    where
        F: Fn(
                DeviceBuildParameters,
                Sender<DeviceSelectorEvent>,
                Sender<crate::StatusUpdate>,
                &dyn Fn() -> bool,
            ) + Sync
            + Send
            + 'static,
        T: 'static,
    {
        let device_selector = DeviceSelector::run(status.clone());
        let selector_sender = device_selector.clone_sender();
        let addrs = configured_addrs();
        let thread = RunLoop::new_with_timeout(
            move |alive| {
                let mut monitor = Monitor::new(addrs, new_device_cb, selector_sender, status);
                monitor.run(alive);

                callback.call(Err(errors::AuthenticatorError::U2FToken(
                    errors::U2FTokenError::NotAllowed,
                )));
            },
            timeout,
        )
        .map_err(|_| errors::AuthenticatorError::Platform)?;

        Ok(Self {
            thread,
            device_selector,
        })
    }

    pub fn cancel(&mut self) {
        info!("transaction cancelled");
        self.device_selector.stop();
        self.thread.cancel();
    }
}
