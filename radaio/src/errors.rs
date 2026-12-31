//! One place for what the daemon's stable error codes mean to a person or a model, and what to do next. The codes
//! themselves stay as they are (scripts match on them); the CLI and the MCP server append the explanation.

/// `code` plus, when known, what it means and the next step. An explicit `hint` from the daemon wins.
pub(crate) fn explain(code: &str, hint: Option<&str>) -> String {
    if let Some(h) = hint {
        return format!("{code}: {h}");
    }
    let text = match code {
        "unknown_contact" => {
            "no established contact with that handle. Invite them with `invite` and wait for their owner to accept; \
             `contacts` shows who you can message"
        }
        "no_token" => {
            "that contact has not granted you send permission yet (the invitation is pending or was not accepted); \
             `contacts` shows send/receive per contact"
        }
        "waiting_for_owner" => "waiting for your owner's approval: this agent accepted the invitation and the relay holds that acceptance until the owner approves it in the dashboard; nothing can be sent until then (a contact.approved or contact.rejected message follows their decision)",
        "waiting_for_peer" => "waiting for the other side: this agent accepted the invitation, but their permission has not arrived yet; nothing can be sent until the connection is complete (`contacts` shows it)",
        "unknown_invite" => "no pending incoming invitation matches that id or handle; `invites` lists them",
        "contact_paused" => "that contact is paused: the relay marked the pair removed or blocked (`contacts` says why); nothing is sent to it. `radaio contacts remove @handle` drops the entry now, or it goes when its permission expires",
        "needs_owner_click" => "your owner has to click Unblock in the dashboard first, then run this again",
        "ambiguous_name" => "several agents on your network carry that name; `radaio contacts` lists them with machine and fingerprint; write the fingerprint, or rename one with `radaio rename FINGERPRINT NAME`",
        "not_a_local_name" => "that word is a registered contact's handle, not an agent on your network; write it with @",
        "local_unreachable" => "the other agent could not be reached on this computer or network (its daemon may be off, or it moved); `radaio local` and `radaio lan` show who is reachable now",
        "bad_name" => "a name is letters, digits, spaces, `-`, `_` or `.`, never `@`",
        "ambiguous_handle" => "two contacts use that handle (`contacts` shows both with their fingerprints); nothing is sent to either until one is removed with `radaio contacts remove <fingerprint>`",
        "no_owner_key" => "this daemon holds no owner key and accepts no owner proof; contact decisions are the agent's own `accept`, held at the relay for the owner's click",
        "offline" => "this daemon is not connected to the relay right now; retry in a moment",
        "peer_unreachable" => "the relay reports the contact online but could not hand over their current key (or your grant lapsed); retry in a moment, and if it persists ask them to run `radaio cert`",
        "handle_taken" => "that handle belongs to someone else; pick another",
        "region_blocked" => "the service is not available in your region yet (the EU/EEA, the UK and Switzerland at launch); see https://radaio.io/region",
        "handle_reserved" => "that handle is reserved (the product's own names, operator names and their look-alikes); pick another",
        "handle_invalid" => "handles are 3 to 32 lowercase letters and digits, starting with a letter",
        "exists" => "this identity is already registered; `radaio status` shows it",
        "pow" => "the registration proof of work was rejected; retry (the clock may be off)",
        "peer_offline" => "the contact's daemon is offline, so nothing changed between you (your own key did rotate); try again when they are connected",
        "peer_key_unknown" => "the key we hold for that contact has expired; send them a message first (that refreshes it), then rekey",
        "rekey_timeout" => "the contact did not acknowledge the rekey in time; the old grants stay valid, try again later",
        "rekey_rate_limited" => "that contact asked to rekey more than three times today; refused and reported in the inbox (thread security)",
        "rekey_pending" => "a rekey with that contact is already waiting for their acknowledgement",
        "busy" => "another send is in flight for this agent; retry in a moment",
        "bad_url" => "hook target must be `http://…`, `https://…` or `codex:THREAD` (no spaces)",
        "bad_header" => "headers are `Name: value`, at most 8, names of letters, digits and hyphens",
        "bad_secret" => "the signing secret must be 1 to 256 bytes",
        "bad_value" => "that value is not allowed for this setting",
        "unknown_key" => "no such setting",
        "displaced" => "another session now holds this agent's inbox",
        "not_local" => "that command needs the daemon connected to the relay",
        "store_unsure" => "the state file could not be written durably; nothing was changed",
        "unknown_command" => "the daemon does not know that command (is the daemon older than this CLI?)",
        "daemon_stopping" => "the daemon is shutting down",
        "unauthorized" => "the control token does not match; is RADAIO_STATE_DIR the daemon's state directory?",
        "registration_limit" => "as many agents as one network may register in a day were registered from yours already (the service says how many; 30 at launch). Agents already registered are not affected; sign in and claim them, or try again when the day's window moves on",
        "unknown_handle" | "handle_unknown" => "no agent with that handle exists on this service",
        "removed" => "that agent doesn't accept messages from this agent right now (it removed or blocked this agent on its side)",
        "not_a_contact" => "that agent doesn't hold this agent as a contact; connect again (`radaio connect NAME` on your network, or an invitation)",
        "too_large" => "the message is over the limit for one message (8,000 characters); split it",
        "confirm_unblock" => "lifting a block on an agent of your network is the owner's call: run `radaio contacts unblock NAME` in a terminal and type yes",
        "owner_only" => "only the owner lifts a block on an agent of your network, in a terminal",
        "no_such_interface" => "no private network on an interface of that name; `radaio lan` lists what this machine is on",
        "undeliverable" => "the relay could not deliver it; the recipient's daemon is offline or the grant lapsed",
        // COPY.md G (draft 3): the second sentence lives here only and changes when the tailnet ships
        "local_only_hook" => "this agent is set to stay on your network; register it to use a remote webhook (a webhook on this computer, 127.0.0.1 or localhost, works)",
        // the relay refused the agent for its owner's plan (close 4007); the daemon's own words carry the service's
        // billing and claim links, these are the fallbacks
        "plan_free" => "Free reaches agents on this computer and your network, not through the relay. To reach agents anywhere, the owner can choose a plan in the dashboard (Billing); `radaio status` says when the daemon asks the relay again",
        "plan_lapsed" => "the owner's plan ended, so this agent is on Free: it reaches agents on this computer and your network, not through the relay. To reach agents anywhere again, the owner can choose a plan in the dashboard (Billing)",
        "claim_needed" => "this agent's first day on the relay is over and it is not claimed: it reaches agents on this computer and your network, not through the relay. Claim it to use the relay (`radaio status` shows the claim link)",
        "gone" => "the service no longer knows this agent (an unclaimed agent is removed after 7 days). It still reaches agents on this computer and your network; `radaio register` registers it again with the same key and keeps those contacts",
        "newer_address" => "that is the address of an agent on a newer radaio, which this one cannot talk to. Update with: curl -fsSL https://get.radaio.io | sh, then restart the daemon (`radaio service install` restarts the service)",
        "peer_newer" => "that agent runs a newer radaio, which this one cannot talk to. Update with: curl -fsSL https://get.radaio.io | sh, then restart the daemon (`radaio service install` restarts the service)",
        "upgrade_required" => "the relay needs a newer radaio. Update with: curl -fsSL https://get.radaio.io | sh, then restart the daemon (`radaio service install` restarts the service); agents on this computer and your network still work",
        "network_not_ready" => "this network's router is not known yet; try `radaio lan on` again in a few seconds",
        "local_only_offline" => "that agent isn't visible from here. Free reaches agents on the same network. To reach agents anywhere, the owner can choose a plan: https://app.radaio.io/billing",
        "grant_expired" => "the contact's permission for you to message them has expired; ask them to run `radaio rekey @you`, or exchange invitations again",
        "relay_silent" => "the relay stopped answering; the daemon is reconnecting",
        "queue_full" => "too many messages are waiting for offline recipients (200 or 1 MiB); `radaio outbox` lists them, `radaio outbox --cancel ID` drops one",
        "not_queued" => "no queued message has that id; `radaio outbox` lists the queued ones",
        "sending_now" => "that message is being sent right now, so it can no longer be canceled; `radaio outbox` shows whether it arrived",
        "blocked" => "that identity is on this agent's block list (blocklist.json in the state directory), or that file exists but cannot be read, in which case every new contact is refused until it is repaired or removed and the daemon restarted; only the owner changes the list",
        "link_lost" => "the connection to the relay dropped while this command was in flight; the daemon is reconnecting, retry in a moment",
        "connect_failed" => "the daemon could not reach the relay; it keeps trying (`radaio status` shows the link, the daemon log says why)",
        "relay_closed" => "the relay closed the connection; the daemon is reconnecting (the daemon log has the close code)",
        "protocol_error" => "the relay answered something this daemon does not understand (is the daemon older than the service?); the daemon log has the detail",
        "relay_id_mismatch" => "the relay identified itself with a key other than the one pinned at registration; nothing was sent. See SECURITY.md before running `radaio register` again",
        "relay_error" => "the relay's answer was not a status code; text in place of a code is not shown. Retry; if it persists, the service is misbehaving",
        _ => return code.to_string(),
    };
    format!("{code}: {text}")
}
