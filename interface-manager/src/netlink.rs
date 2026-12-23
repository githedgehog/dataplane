// SPDX-License-Identifier: Apache-2.0
// Copyright Open Network Fabric Authors

//! Netlink helpers

use futures::StreamExt;
use rtnetlink::packet_core::{
    NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use tracing::{error, warn};

/// How many times a dump is requested if the dumps get interrupted
const DUMP_ATTEMPTS: usize = 10;

/// Take a snapshot of the objects requested by `request` (e.g. `GetLink`)
/// and return the messages of the dump in a vector, without parsing them.
/// `what` names the objects, for logging.
///
/// The kernel flags a dump as interrupted if the objects changed during the dump
/// (for links, if links were added or removed), as it may have missed some.
/// If that happens, the snapshot is retried up to `DUMP_ATTEMPTS` times.
///
/// We don't use the `execute()` methods of rtnetlink since they drop the
/// headers of the replies that tell if the dump got interrupted (`NLM_F_DUMP_INTR`).
///
/// The connection of `handle` must forward the end of the dumps by calling
/// `set_forward_done(true)`. Otherwise, this function cannot distinguish if a dump
/// was complete or not.
///
/// # Errors
///
/// Fails if the request fails, if the kernel reports an error, if a dump does not
/// complete or if the dumps keep on getting interrupted.
pub(crate) async fn snapshot(
    handle: &rtnetlink::Handle,
    request: RouteNetlinkMessage,
    what: &str,
) -> std::io::Result<Vec<NetlinkMessage<RouteNetlinkMessage>>> {
    let mut request = NetlinkMessage::from(request);
    request.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

    for attempt in 1..=DUMP_ATTEMPTS {
        let mut replies = handle
            .clone()
            .request(request.clone())
            .map_err(std::io::Error::other)?;

        let mut interrupted = false;
        let mut done = false;
        let mut messages = Vec::new();

        while let Some(msg) = replies.next().await {
            match &msg.payload {
                NetlinkPayload::Error(e) => {
                    error!("Failed to dump the {what}: {e}");
                    return Err(std::io::Error::other(e.to_string()));
                }
                // the dump ended, but it failed and may be incomplete
                NetlinkPayload::Done(d) if d.code != 0 => {
                    let e = std::io::Error::from_raw_os_error(-d.code);
                    error!("Failed to dump the {what}: {e}");
                    return Err(e);
                }
                NetlinkPayload::Done(_) => done = true,
                _ => {}
            }
            // the flag may be set on any message of the dump, including the final one (Done)
            interrupted |= msg.header.flags & NLM_F_DUMP_INTR != 0;
            if !interrupted && !done {
                messages.push(msg);
            }
        }

        // without Done, the dump is incomplete: the connection is gone
        if !done {
            error!("The dump of the {what} ended without completing");
            return Err(std::io::Error::other(format!(
                "dump of the {what} ended without completing"
            )));
        }

        // if the dump wasn't interrupted, we got a full dump
        if !interrupted {
            return Ok(messages);
        }
        warn!("The dump of the {what} got interrupted (attempt {attempt} of {DUMP_ATTEMPTS})");
    }

    error!("The dump of the {what} got interrupted {DUMP_ATTEMPTS} times");
    Err(std::io::Error::other(format!(
        "dumps of the {what} keep getting interrupted"
    )))
}
