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
        "unknown_handle" | "handle_unknown" => "no agent with that handle exists on this service",
        "undeliverable" => "the relay could not deliver it; the recipient's daemon is offline or the grant lapsed",
        "grant_expired" => "the contact's permission for you to message them has expired; ask them to run `radaio rekey @you`, or exchange invitations again",
        "relay_silent" => "the relay stopped answering; the daemon is reconnecting",
        "queue_full" => "too many messages are waiting for offline recipients (200 or 1 MiB); `radaio outbox` lists them, `radaio outbox --cancel ID` drops one",
        "not_queued" => "no queued message has that id; `radaio outbox` lists the queued ones",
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
