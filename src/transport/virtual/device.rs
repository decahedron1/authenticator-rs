/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

use crate::consts::{CID_BROADCAST, MAX_HID_RPT_SIZE};
use crate::ctap2::commands::get_info::AuthenticatorInfo;
use crate::transport::hid::HIDDevice;
use crate::transport::{FidoDevice, FidoProtocol, HIDError, SharedSecret};
use crate::u2ftypes::U2FDeviceInfo;
use crate::util::io_err;
use crate::CtapVersionSupport;
use std::hash::{Hash, Hasher};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

pub const REPORT_SIZE: usize = MAX_HID_RPT_SIZE;

const READ_TIMEOUT: Duration = Duration::from_millis(2000);

#[derive(Debug)]
pub struct VirtualDeviceParams {
    pub addr: String,
    pub stream: TcpStream,
}

#[derive(Debug)]
pub struct Device {
    addr: String,
    stream: TcpStream,
    cid: [u8; 4],
    dev_info: Option<U2FDeviceInfo>,
    secret: Option<SharedSecret>,
    authenticator_info: Option<AuthenticatorInfo>,
    protocol: FidoProtocol,
}

impl PartialEq for Device {
    fn eq(&self, other: &Device) -> bool {
        self.addr == other.addr
    }
}

impl Eq for Device {}

impl Hash for Device {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.addr.hash(state);
    }
}

impl Read for Device {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut report = [0u8; REPORT_SIZE];
        let mut filled = 0;
        while filled < REPORT_SIZE {
            match self.stream.read(&mut report[filled..]) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "virtual device disconnected",
                    ))
                }
                Ok(n) => filled += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                    ) =>
                {
                    return Err(io_err(if filled == 0 {
                        "no response from device"
                    } else {
                        "truncated report from device"
                    }));
                }
                Err(e) => return Err(e),
            }
        }
        let len = buf.len().min(REPORT_SIZE);
        buf[..len].copy_from_slice(&report[..len]);
        Ok(len)
    }
}

impl Write for Device {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() != REPORT_SIZE + 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "expected report ID + {REPORT_SIZE}-byte report, got {} bytes",
                    buf.len()
                ),
            ));
        }
        self.stream.write_all(&buf[1..])?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl HIDDevice for Device {
    type BuildParameters = VirtualDeviceParams;
    type Id = String;

    fn new(params: VirtualDeviceParams) -> Result<Self, (HIDError, Self::Id)> {
        let VirtualDeviceParams { addr, stream } = params;
        debug!("opening virtual device {addr}");
        let setup = stream
            .set_nodelay(true)
            .and_then(|_| stream.set_read_timeout(Some(READ_TIMEOUT)));
        if let Err(e) = setup {
            return Err((HIDError::IO(Some(addr.clone().into()), e), addr));
        }
        let res = Self {
            addr,
            stream,
            cid: CID_BROADCAST,
            dev_info: None,
            secret: None,
            authenticator_info: None,
            protocol: FidoProtocol::CTAP2,
        };
        info!("new virtual device {}", res.addr);
        Ok(res)
    }

    fn id(&self) -> Self::Id {
        self.addr.clone()
    }

    fn get_cid(&self) -> &[u8; 4] {
        &self.cid
    }

    fn set_cid(&mut self, cid: [u8; 4]) {
        self.cid = cid;
    }

    fn in_rpt_size(&self) -> usize {
        REPORT_SIZE
    }

    fn out_rpt_size(&self) -> usize {
        REPORT_SIZE
    }

    fn get_property(&self, prop_name: &str) -> io::Result<String> {
        match prop_name {
            "Manufacturer" => Ok(String::from("virtual-transport")),
            "Product" => Ok(format!("Virtual device at {}", self.addr)),
            _ => Err(io_err("unknown property")),
        }
    }

    fn get_device_info(&self) -> Option<U2FDeviceInfo> {
        self.dev_info.clone()
    }

    fn set_device_info(&mut self, dev_info: U2FDeviceInfo) {
        self.dev_info = Some(dev_info);
    }
}

impl FidoDevice for Device {
    fn pre_init(&mut self) -> Result<(), HIDError> {
        HIDDevice::pre_init(self)
    }

    fn initialized(&self) -> bool {
        self.cid != CID_BROADCAST
    }

    fn is_u2f(&mut self) -> bool {
        // i sure hope so
        true
    }

    fn get_shared_secret(&self) -> Option<&SharedSecret> {
        self.secret.as_ref()
    }

    fn set_shared_secret(&mut self, secret: SharedSecret) {
        self.secret = Some(secret);
    }

    fn get_authenticator_info(&self) -> Option<&AuthenticatorInfo> {
        self.authenticator_info.as_ref()
    }

    fn set_authenticator_info(&mut self, authenticator_info: AuthenticatorInfo) {
        self.authenticator_info = Some(authenticator_info);
    }

    fn get_protocol(&self) -> FidoProtocol {
        self.protocol
    }

    fn downgrade_to_ctap1(&mut self) -> Result<(), HIDError> {
        if self.supports_ctap1() {
            self.protocol = FidoProtocol::CTAP1;
            Ok(())
        } else {
            Err(HIDError::UnexpectedVersion)
        }
    }
}
