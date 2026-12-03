#[cfg(not(target_os = "linux"))]
compile_error!("ipv6-watch currently supports Linux only");

mod address;
mod config;
mod output;
mod router;

use std::{env, future::pending, net::Ipv6Addr, process::ExitCode};

use futures_util::{StreamExt, TryStreamExt};
use rtnetlink::{
    Handle, MulticastGroup, new_multicast_connection,
    packet_core::NetlinkPayload,
    packet_route::{
        AddressFamily, RouteNetlinkMessage,
        link::{LinkAttribute, LinkMessage},
    },
};
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

use crate::{
    address::{AddressTracker, is_routable, record_from_message},
    config::{Command, Config, USAGE, parse_arguments},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = match parse_arguments(env::args().skip(1)) {
        Ok(Command::Run(options)) => options.load(),
        Ok(Command::Help) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(error) => Err(error),
    };
    let config = match config {
        Ok(config) => config,
        Err(error) => {
            eprintln!("ipv6-watch: {error}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(config).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ipv6-watch: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(config: Config) -> Result<(), String> {
    let mut interrupt = signal(SignalKind::interrupt())
        .map_err(|error| format!("failed to install SIGINT handler: {error}"))?;
    let mut terminate = signal(SignalKind::terminate())
        .map_err(|error| format!("failed to install SIGTERM handler: {error}"))?;
    let (connection, handle, mut messages) =
        new_multicast_connection(&[MulticastGroup::Ipv6Ifaddr, MulticastGroup::Link])
            .map_err(|error| format!("failed to open Route Netlink socket: {error}"))?;
    let mut connection_task = tokio::spawn(connection);

    let initial_index = match find_interface(&handle, &config.interface).await {
        Ok(Some(index)) => index,
        Ok(None) => {
            connection_task.abort();
            return Err(format!("interface {:?} does not exist", config.interface));
        }
        Err(error) => {
            connection_task.abort();
            return Err(error);
        }
    };
    let (notifier, mut worker) = if let Some(router) = config.router {
        let (sender, receiver) = watch::channel(None);
        (
            Some(sender),
            Some(tokio::spawn(router::synchronize(router, receiver))),
        )
    } else {
        (None, None)
    };

    let mut tracker = AddressTracker::new(initial_index, config.include_temporary);
    let result = async {
        refresh_addresses(&handle, initial_index, &config.interface, &mut tracker, notifier.as_ref(), true).await?;
        let mut watched_index = Some(initial_index);
        loop {
            tokio::select! {
                _ = interrupt.recv() => return Ok(()),
                _ = terminate.recv() => return Ok(()),
                result = &mut connection_task => {
                    return Err(match result {
                        Ok(()) => "Route Netlink connection closed unexpectedly".to_owned(),
                        Err(error) => format!("Route Netlink connection task failed: {error}"),
                    });
                }
                result = async {
                    match worker.as_mut() {
                        Some(task) => task.await,
                        None => pending().await,
                    }
                } => {
                    worker.take();
                    return Err(match result {
                        Ok(Ok(())) => "router synchronization stopped unexpectedly".to_owned(),
                        Ok(Err(error)) => error,
                        Err(error) => format!("router task failed: {error}"),
                    });
                }
                message = messages.next() => {
                    let Some((message, _source)) = message else {
                        return Err("Route Netlink event stream closed unexpectedly".to_owned());
                    };
                    match message.payload {
                        NetlinkPayload::InnerMessage(
                            RouteNetlinkMessage::NewAddress(message) | RouteNetlinkMessage::DelAddress(message)
                        ) if Some(message.header.index) == watched_index && message.header.family == AddressFamily::Inet6 => {
                            refresh_addresses(&handle, message.header.index, &config.interface, &mut tracker, notifier.as_ref(), false).await?;
                        }
                        NetlinkPayload::InnerMessage(
                            RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link)
                        ) if Some(link.header.index) == watched_index || has_name(&link, &config.interface) => {
                            let current = find_interface(&handle, &config.interface).await?;
                            if current != watched_index {
                                watched_index = current;
                                if let Some(index) = current {
                                    tracker = AddressTracker::new(index, config.include_temporary);
                                    refresh_addresses(&handle, index, &config.interface, &mut tracker, notifier.as_ref(), false).await?;
                                } else {
                                    publish_address(notifier.as_ref(), None);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }.await;

    drop(notifier);
    connection_task.abort();
    if let Some(worker) = worker {
        worker
            .await
            .map_err(|error| format!("router task failed: {error}"))??;
    }
    result
}

async fn refresh_addresses(
    handle: &Handle,
    interface_index: u32,
    interface: &str,
    tracker: &mut AddressTracker,
    notifier: Option<&watch::Sender<Option<Ipv6Addr>>>,
    startup: bool,
) -> Result<(), String> {
    // The subscription is already active. Use notifications as triggers to
    // read current kernel state, including events queued during the first dump.
    let mut request = handle
        .address()
        .get()
        .set_link_index_filter(interface_index);
    request.message_mut().header.family = AddressFamily::Inet6;
    let mut addresses = request.execute();
    let mut records = Vec::new();
    while let Some(message) = addresses
        .try_next()
        .await
        .map_err(|error| format!("failed to read the current IPv6 addresses: {error}"))?
    {
        records.extend(record_from_message(&message));
    }
    let snapshot = tracker.refresh(records);

    if startup {
        output::write_current(interface, snapshot.preferred)
            .map_err(|error| format!("failed to write output: {error}"))?;
    } else {
        for address in snapshot.new_addresses {
            output::write_new(interface, address)
                .map_err(|error| format!("failed to write output: {error}"))?;
        }
    }

    let desired = snapshot
        .preferred
        .map(|key| key.address)
        .filter(|address| is_routable(*address));
    publish_address(notifier, desired);
    Ok(())
}

fn publish_address(notifier: Option<&watch::Sender<Option<Ipv6Addr>>>, desired: Option<Ipv6Addr>) {
    if let Some(notifier) = notifier {
        notifier.send_if_modified(|current| {
            if *current == desired {
                return false;
            }
            *current = desired;
            true
        });
    }
}

fn has_name(link: &LinkMessage, name: &str) -> bool {
    link.attributes
        .iter()
        .any(|attribute| matches!(attribute, LinkAttribute::IfName(value) if value == name))
}

async fn find_interface(handle: &Handle, name: &str) -> Result<Option<u32>, String> {
    let mut links = handle.link().get().execute();

    while let Some(link) = links
        .try_next()
        .await
        .map_err(|error| format!("failed to look up interface {name:?}: {error}"))?
    {
        if has_name(&link, name) {
            return Ok(Some(link.header.index));
        }
    }

    Ok(None)
}
