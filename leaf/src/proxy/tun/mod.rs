pub mod inbound;

#[cfg(all(
    feature = "netstack-smoltcp",
    target_os = "linux",
    not(target_env = "ohos")
))]
mod linux_tun_offload;

#[cfg(feature = "netstack-lwip")]
pub use netstack_lwip;

#[cfg(feature = "netstack-smoltcp")]
pub use netstack_smoltcp;
