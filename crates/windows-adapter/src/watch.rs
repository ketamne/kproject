//! Read-only IP Helper subscriptions. Callbacks enqueue one wakeup, never query or block.
use std::{
    ffi::c_void,
    io,
    ptr::null_mut,
    sync::mpsc::{self, Receiver, SyncSender},
};
use windows_sys::Win32::{
    Foundation::HANDLE, NetworkManagement::IpHelper::*, Networking::WinSock::AF_UNSPEC,
};

pub struct NetworkWatch {
    handles: Vec<HANDLE>,
    context: Option<Box<SyncSender<()>>>,
}
impl NetworkWatch {
    /// `initial` enables an OS-generated registration notification for a lifecycle test.
    pub fn subscribe(initial: bool) -> io::Result<(Self, Receiver<()>)> {
        let (sender, receiver) = mpsc::sync_channel(1);
        let mut watch = Self {
            handles: Vec::new(),
            context: Some(Box::new(sender)),
        };
        let context =
            (&**watch.context.as_ref().unwrap() as *const SyncSender<()>).cast::<c_void>();
        let mut handle = null_mut();
        let result = unsafe {
            NotifyIpInterfaceChange(
                AF_UNSPEC,
                Some(interface_changed),
                context,
                initial as u8,
                &mut handle,
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        watch.handles.push(handle);
        let result = unsafe {
            NotifyRouteChange2(
                AF_UNSPEC,
                Some(route_changed),
                context,
                initial as u8,
                &mut handle,
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        watch.handles.push(handle);
        let result = unsafe {
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                Some(address_changed),
                context,
                initial as u8,
                &mut handle,
            )
        };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        watch.handles.push(handle);
        Ok((watch, receiver))
    }

    pub fn stop(&mut self) -> io::Result<()> {
        let mut failure = None;
        for handle in self.handles.drain(..) {
            // Called outside callbacks; Windows waits for running callbacks before returning.
            let result = unsafe { CancelMibChangeNotify2(handle) };
            if result != 0 {
                failure = Some(io::Error::from_raw_os_error(result as i32));
            }
        }
        if let Some(error) = failure {
            // An unconfirmed cancellation cannot justify freeing a live callback context.
            // Leak this tiny sender on the exceptional path to prevent use-after-free.
            if let Some(context) = self.context.take() {
                Box::leak(context);
            }
            Err(error)
        } else {
            self.context.take();
            Ok(())
        }
    }
}
impl Drop for NetworkWatch {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
unsafe fn signal(context: *const c_void) {
    if !context.is_null() {
        let sender = unsafe { &*context.cast::<SyncSender<()>>() };
        let _ = sender.try_send(());
    }
}
unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe {
        signal(context);
    }
}
unsafe extern "system" fn route_changed(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe {
        signal(context);
    }
}
unsafe extern "system" fn address_changed(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    unsafe {
        signal(context);
    }
}

pub fn self_test() -> io::Result<()> {
    let (mut watch, receiver) = NetworkWatch::subscribe(true)?;
    receiver
        .recv_timeout(std::time::Duration::from_secs(5))
        .map_err(io::Error::other)?;
    watch.stop()?;
    while receiver.try_recv().is_ok() {}
    if !matches!(receiver.try_recv(), Err(mpsc::TryRecvError::Disconnected)) {
        return Err(io::Error::other(
            "canal de notificacao ainda aberto apos cancelar",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn callbacks_coalesce_bursts_without_blocking() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let context = (&sender as *const SyncSender<()>).cast();
        for _ in 0..10_000 {
            unsafe {
                signal(context);
            }
        }
        assert!(receiver.try_recv().is_ok());
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
    }
    #[test]
    fn native_subscriptions_start_and_stop_without_network_mutation() {
        self_test().unwrap();
    }
}
