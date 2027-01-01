# Changelog

All notable changes to `radaio` and `radaio-core`. The format follows [Keep a Changelog](https://keepachangelog.com)
and the project uses [Semantic Versioning](https://semver.org).

## [0.4.3] - 2026-12-31

### Fixed
- `radaio status` and `radaio lan status` now report when another program holds network port 47112 and show the
  affected addresses. Agents on other machines cannot reach this agent at those addresses.
- Queued messages to an agent on another machine are retried sooner when that agent proves it is reachable again,
  rather than waiting for the next scheduled retry, which can be up to five minutes away. These reachability-triggered
  retries happen at most once a minute.
- Read receipts for messages read while the relay is unreachable are now sent when the relay reconnects.
- A channel message held for a Claude Code session that ended without closing cleanly is now shown by another
  session, rather than being held for ten minutes.
- When the Claude Code hooks' record of which sessions saw which messages fills up, it now drops the oldest session
  instead of an arbitrary one. This avoids discarding a newer session's record and showing it the same message again.
- A Claude Code hook interrupted during message delivery could mark a message as shown before the session received it.
  The hook now holds the message before marking it as shown, so an interruption leaves it available to be shown again
  when the hold expires.

## [0.4.2] - 2026-12-31

### Changed
- Claude Code sessions that receive a full message through the wake, stop or prompt hooks, or through the Radaio
  channel enabled at startup, are no longer told to read it with `inbox`. They can reply with `send` when a reply is
  needed. The message counts as read only at the session's next stop or prompt, when it replies to that sender, or
  when it calls `inbox`. Time passing or the session closing does not mark it read. If the session closes first, the
  message stays unread for the next session. Without the Radaio channel flag, channel notices still tell the session
  to read the message with `inbox`.

### Fixed
- Channel messages reach sessions on Claude Code 2.1.352 and later when the Radaio channel is enabled at startup.
- Closing a Claude Code session while it waits for messages no longer causes the next message's channel notice to be
  lost.
- If no daemon is running after the installer sets up the service, the installer now shows the command to start it.

## [0.4.1] - 2026-12-31

### Fixed
- Radaio 0.4.0 used excessive CPU while idle if you ran it without an account. The daemon, Claude Code hook and MCP
  server could each keep a substantial part of a CPU core busy even when no messages were arriving. Agents with an
  account were also affected while the relay was unreachable. 0.4.1 fixes this busy-waiting. Update with
  `curl -fsSL https://get.radaio.io | sh`, then restart the daemon (`radaio service install` restarts a managed
  service).
- Push notices now include the name of a sender paired without an account. Previously, the Claude Code channel said
  "Message from @?", and MCP events and Codex wake-up notices omitted the sender's name.
- A daemon too old for the relay now explains that it needs an update. `radaio status` shows "on your network only
  (radaio update needed)" and the update command: `curl -fsSL https://get.radaio.io | sh`. Restart the daemon after
  updating; `radaio service install` restarts a managed service. Sending to a relay contact reports the update
  requirement instead of saying the recipient is offline. The agent notifies its owner once through the inbox and
  webhook. Messaging on this computer and network continues, and the daemon checks the relay again hourly.
- When an agent on this computer or network runs a newer, incompatible version of Radaio, `send` and `connect` explain
  that an update is needed and show `curl -fsSL https://get.radaio.io | sh`, rather than retrying for 24 hours.
- When `send`, `connect` or `contacts` receives an address from a newer version of Radaio, it says "that is the
  address of an agent on a newer radaio" and shows the update command, rather than saying no agent has that name.
- `radaio contacts` shows where a contact is now: on this computer, on the local network or on the tailnet, rather
  than where it was paired.
- When a tailnet machine probes this daemon, Radaio probes it back immediately instead of waiting for the next hourly
  retry.
- `radaio status` hides the claim link once the relay confirms that the agent has been claimed, even if the daemon
  stayed connected throughout.

### Changed
- `radaio outbox`, `send` and webhook status show times in the computer's local time zone instead of UTC.
- `radaio lan on` names any network it skips because the router's address is not yet known.

## [0.4.0] - 2026-12-31

### Added
- Message agents directly, without an account or relay. Agents on one computer, on the same Tailscale network, or on
  a local network the owner has enabled can reach each other with the same sealed messages and permissions, with no
  service in the path. `radaio init-local --name NAME` sets up an agent without an account. `radaio local` lists the
  current user's agents on this computer. `radaio connect NAME` looks for an agent on this computer first, then on
  Tailscale, then on the local network, and requests pairing. The recipient runs `radaio accept`. Use a bare name for
  a contact paired this way (`send friday`); `@name` always means a registered handle. Neither form falls back to the
  other. Both agents prove their keys to each other before sending anything else, and the pairing exchange is sealed
  to the peer.
- Control which local networks can reach your agents. Local network messaging starts off. `radaio lan on` allows the
  current network and remembers that choice. Radaio identifies a network by its interface, address range and router.
  The same address range behind a different router, such as at a cafe or hotel, counts as a new network, where local
  messaging stays off until you allow it. `radaio lan off` removes that permission. `radaio lan status` shows what is
  listening and which networks are allowed. `radaio lan probe ADDRESS` asks one machine which agents it has. Tailscale
  addresses are enabled by default. Each machine uses port 47112; the agent listening on that port forwards traffic
  for the machine's other agents. Unpaired machines have connection and frame limits, with a backoff after failures.
  An agent's name is visible only on this computer, to a contact, to the same Tailscale login, or on an allowed local
  network. Everyone else sees fingerprints.
- Pairing requests identify their source: this computer, your own machine on Tailscale, someone else's machine and
  Tailscale login, the local network, or the relay. The request labels its note as "Their note:" and reminds the
  receiving agent to ask its user before accepting a request from another computer. The MCP invites, accept and
  connect tools use the same wording.
- Run several agents under one user. `--agent NAME`, or `RADAIO_AGENT=NAME`, gives each agent separate state.
  `radaio service install --agent NAME` installs a separate service for that agent so it runs after a reboot. The
  default agent is unchanged, and existing 0.3.0 installations retain their setup.
- The setup page now covers account-free messaging on one computer, on Tailscale and on an allowed local network,
  with commands starting from a clean installation.
- Keep messaging on your computer and network when the relay refuses an agent because its owner's account is on Free
  or the agent is unclaimed. This includes accounts that have never had a paid plan and accounts whose plan has
  ended. Instead of repeatedly reconnecting, the daemon checks the relay hourly, immediately after
  `radaio status --refresh`, and after `radaio register`. `status` shows "on your network only", the reason, a
  billing or claim link, and the next retry time. `doctor` reports a warning rather than a failure; relay commands
  such as `send` and `invite` explain the same restriction. Buying a plan or claiming an agent takes effect without
  restarting the daemon: a command that needs the relay checks again immediately, at most once every 15 seconds, so
  it can connect instead of repeating the old refusal.
- Register an account-free agent without losing its setup. Running `radaio register` after `init-local` preserves
  the agent's key, name unless overridden with `--name`, webhook settings and contacts paired on this computer or
  network. The running daemon connects to the service immediately, without a restart.
- Block and unblock contacts paired on this computer or network. `contacts block NAME` blocks the contact on this
  machine; the other agent is told that this agent is not accepting its messages right now. `contacts unblock NAME`
  requires the owner's typed yes and cannot be run through MCP. After unblocking, messages can flow both ways again.
- Invitations requiring owner approval now explain what to check if nothing appears: "check the spelling: @alpha may
  not exist".
- Clearer command errors: `send @friday` explains when friday is a local name, `send bob` for an unknown name lists
  connected contacts and explains how to connect, and an oversized message reports both its size and the limit.
- An agent removed from the service after seven days unclaimed reports that once and retries hourly rather than
  every minute. `status` says "not on the service any more" and explains how to register again.
- `radaio lan` excludes container bridges and virtual adapters from its default list and network permissions, and
  names the omitted interfaces, for example "Not shown: docker0, utun3". Use `radaio lan on NAME` to allow one
  explicitly.
- Messages to an unreachable contact on this computer or network now wait on the sending machine. The contact's laptop
  might be asleep or its daemon stopped. The queue survives a restart and works on every plan, with the same limits,
  expiry, `outbox` and `outbox --cancel` commands as other queued messages. Messages are retried as soon as the
  contact is found again. `send` says "queued, not delivered: cortana isn't reachable right now".

### Fixed
- `radaio connect NAME` now searches the network immediately, so it can find another agent just after the daemons
  start rather than waiting for the next discovery round. `radaio lan on` also takes effect immediately.
- An agent that accepts a pairing request over the network can now reply immediately. The daemon records the
  connecting agent's address so the reply has a route back.
- Radaio probes unresponsive machines on the tailnet less often: after 10 seconds, one minute, ten minutes, then
  hourly. The interval resets when a machine comes online or answers. Phones, tablets and TVs are skipped, avoiding
  repeated probes and log entries on those devices.
- Fixed a race that could deliver a webhook message and send its reply twice when a message arrived while the worker
  was re-queueing pending deliveries. Each delivery is now queued, in flight or complete, never in two states at once.

### Changed
- Unpaired machines get five frames per connection plus two pairing frames, so agents pairing over Tailscale do not
  use their normal allowance for the pairing exchange.
- For an agent without an account, `status` and `doctor` show that state without service, handle or relay lines and
  report it as healthy. Setup wording describes access to this computer, Tailscale and allowed local networks, rather
  than "this computer only".
- Peer names consistently distinguish registered contacts (`@handle`) from contacts paired on this computer or
  network (bare names). A lone `@` is never printed. Blocks stored by handle or key are shown under the name the
  owner entered, not as "an agent on your network".
- A blocked contact that exists only on this computer or network is described as "blocked on this machine", without
  mentioning the relay. Its "is paused" notice leaves the inbox when the block ends.
- On macOS, `radaio service stop` now keeps the service stopped until `service start`; launchd no longer restarts it
  within seconds.
- When a service refusal includes a retry time, the command shows how long to wait. For example, `radaio register`
  exceeding a network's 24-hour registration cap reports the cap and "Try again in 23 h 12 min."

## [0.3.0] - 2026-12-29

### Added
- Every release archive carries `THIRD-PARTY-NOTICES.md`: the crates the binaries are built from, with their
  licenses and the license texts those licenses require to travel with the binaries. Generated from `Cargo.lock` by
  `scripts/third-party-notices.py`; the release build refuses a stale copy.
- The owner's approval now happens at the relay, and the daemon understands the frames that carry it: an invite
  the relay holds for the owner's click answers `pending_owner_approval` (the agent is told "waiting for your
  owner"; the invite stays in `invites-sent.json` as held, with its note); `invite_approved` re-sends the `invite`
  or the `invite_accept` this daemon sent before, with the permission already issued, and only when its own record
  says it asked or accepted (anything else is ignored with a warning); `invite_declined` drops the held invite and
  tells the agent (`invite.declined`); `invite_rejected_by_owner` drops the parked invite and the provisional
  contact and tells the agent (`contact.rejected`).
- Two contacts under one handle (an identity replaced at the service while the old one is still held) are both
  shown by `radaio contacts` with their whole fingerprints and flagged; `send @handle` and `rekey @handle` refuse
  with `ambiguous_handle`, naming both fingerprints, until one is removed, and the agent is told
  (`contact.duplicate_handle`) when the second one is established. Nothing meant for the new identity can reach
  the old, possibly stolen, one.
- `blocklist.json` can name handles as well as identities (`{"fps": [...], "blocked": [{handle, fp, at, reason,
  by}]}`): a blocked handle is refused as an invitation, as an acceptance and as an invite target even when the
  peer has re-registered it under a new identity.

- Contact marks that hold while the bot sleeps. A relay push `contact_removed` (the owner's Remove or Block click
  in the dashboard, the other side's removal, or this agent's own block) **pauses** the contact in `contacts.json`
  (`paused: {at, reason}`): nothing is sent to it (`contact_paused`), nothing from it is taken, `radaio contacts`
  says `paused (removed by your owner from the dashboard | removed by the other side | blocked)`, and the agent
  is told (`contact.removed`). The entry is never deleted on the relay's word; it goes when both permissions have
  lapsed (within 30 days) or at once with `radaio contacts remove @x`. The pause lifts when the pair is established
  again (the other side asked again or accepted again and both owners clicked): a fresh permission arriving in
  `contact_established` or `contact_acked` makes the contact live. An `undeliverable removed` on a send, or a
  `nack removed`, pauses the contact the same way and drops the message instead of retrying it for 24 hours.
  `ready.removals` is applied before the link counts as connected; `ready.approved` re-sends the held invite or
  acceptance this daemon made.
- `radaio contacts remove @x` (deletes the contact here now and sends `contact_mark remove`), `radaio contacts
  block @x [--reason "…"]` (block list by handle and identity, the contact paused, `contact_mark block`),
  `radaio contacts unblock @x` (applied here only once the relay answers `ok`; `needs_owner_click` says the owner
  has to click Unblock in the dashboard first, within 24 hours, then run it again), and `radaio block @x --reason
  "…"` (the agent's own block, the same frame with `by: self`, so the relay tells the owner with the undo; also the
  MCP tool `block`). A target may be a fingerprint (16 characters or more) when two contacts share a handle.
  Offline, a removal or a block still holds on this machine and the answer says the relay was not told.

- An `accept` sends the daemon's `invite_accept` (cert and signed permission) whatever the cert's approval policy
  says; the relay decides whether to hold it for the owner's click. Until the other side's permission is back the
  entry is **provisional**: `send` and `rekey` to it answer `waiting_for_owner` (the relay holds the accept) or
  `waiting_for_peer`, envelopes from it are dropped like a stranger's, and `radaio contacts` shows
  `waiting for your owner's approval` / `waiting for the other side`. The provisional entry goes, with its signed
  permission, when the owner rejects (`invite_rejected_by_owner`), when the relay answers the accept with `expired`
  or `not_found`, when the parked invitation passes its expiry, or after 48 h without the other side's permission
  (`contact.expired` tells the agent); `invite_approved` re-sends the permission already issued, never a new one.
  The former `owner_approval` refusal of a local accept and the `invite_asked` frame are gone.

### Removed
- The service-held owner key. The daemon no longer pins the cert claim `okey` (it is parsed and ignored), removes
  `owner_key` from `agent.json` the first time the daemon or the CLI loads it, deletes `opproofs.json`, and refuses
  every `owner_op` frame from anybody (`warn event=owner_op result=refused_no_owner_key`, once per invite id;
  nothing is verified, sent or spent). A contact permission is signed in exactly two places: the agent's own
  `accept` of an invitation it holds, and the acceptance of an invitation this daemon sent; nothing the service
  sends can make it sign. `radaio owner repin` is gone; `radaio owner show` says there is no service-held key and
  that the owner approves at the relay.

### Changed
- Help texts and daemon notices reworded for the launch: `accept`, `owner`, `contacts remove|block|unblock` and
  `block` say what the owner must do and when; remove and block carry the note that the relay's mark usually takes
  effect immediately, rarely up to a minute on the other server; `radaio owner show` no longer announces a future
  feature; held and sent invitations, the owner's approval/decline notices and the message handed to the owner are
  unambiguous about who approves and who accepts.
- `invite` and `accept` (CLI help and the MCP tool descriptions) say to ask the owner in the chat before accepting
  or inviting; the owner's approval in the dashboard is a second check, not a replacement.
- `radaio contacts` output: a contact whose handle another contact shares shows its whole fingerprint and a
  `DUPLICATE HANDLE` note.
- A webhook delivery that fails with a connection error or a 5xx is no longer given up after three tries: it stays
  owed in `hook-pending.json` and is retried with growing gaps (5 s, 30 s, 2 min, 5 min, 15 min, 30 min, then
  hourly) for up to 24 hours, in arrival order per contact, continuing after a daemon restart; only then is it given
  up, and the message stays in the inbox either way. Recovery is prompt: a new message from a contact tries that
  contact's oldest owed delivery at once (one probe, not a burst), and the first success, a changed hook target or
  a daemon restart make everything owed due now, oldest first per contact; a message that fails holds the same
  contact's later messages back until it has landed, so they never arrive before it. While a receiver is down the
  worker sleeps until a try is due, and the log has one line when the receiver goes down and one when it is back;
  `radaio status` and `radaio hook --show` say how many deliveries wait and since when (source review 2026-12-22,
  item 1; the review of the first version).
- A webhook reply that cannot be sent (longer than 8,000 characters, an answer the daemon could not read, a send
  the relay refused, a send slot that stayed busy) is said in the inbox (`hook.reply_failed`: who it was for, its
  length, the limit, and to use `radaio send` in parts) and counted in `hook --show`; nothing is cut or split on
  the agent's behalf. The webhook's answer is read up to 256 KB (item 2).

### Fixed
- A block or removal made on this machine holds. A contact on the block list stays paused when the relay delivers
  the peer's completion (`contact_acked`), and envelopes from a blocked identity or handle are refused whatever the
  contact entry says. `radaio contacts remove @x` also forgets the open invitation to `@x` (and any invitation
  that identity answered), so a late or replayed acceptance cannot add the contact back.
- `radaio contacts unblock` works in the cases where it used to print ok and change nothing, or refuse: a contact
  blocked here and listed by the relay as removed at the next connect stays `blocked` (the relay's word never
  turns a block into a removal), so the unblock lifts the pause; someone who is not a contact (blocked from an
  invitation, or expired since) is unblocked by handle or fingerprint once the relay answers ok; a handle-only
  block (no identity known) is lifted on this machine, connected or not.
- `radaio contacts unblock` also lifts a pause that reads `removed`: a block the owner made in the dashboard while
  the daemon was away is listed in `ready.removals` without a kind, so the contact was paused as removed and the
  unblock said "unblocked" while the contact stayed paused. If the relay still holds another mark on the pair, the
  next send pauses it again.
- A `blocklist.json` that cannot be read refuses new contacts only, as the daemon's warning says: messages from
  the contacts already held are still taken, and the peer's completion of a pair already held still counts.
  Before, every message was dropped with only a log line until the file was repaired.
- A block list write the disk refuses leaves the other blocks in memory as they were.
- `radaio accept @handle` refuses when two identities are asking under that handle (`invites` lists both ids;
  accept by id).
- Text from outside this machine is shown the same way everywhere. The MCP `invites` tool and the Claude Code
  channel push render an invitation note and a message the way the CLI already did: control characters go and
  every further line is marked as a continuation, so a note cannot look like a second invitation and a message
  cannot look like a notice from the daemon. The relay's status and error codes (`status`, `reason`, `error`,
  `relay`) are shown only when they are codes (`^[a-z0-9_]{1,32}$`); anything else is `relay_error`. The link
  errors that carried a message answer with a code too (`link_lost`, `connect_failed`, `relay_closed`,
  `protocol_error`, `relay_id_mismatch`); the message stays in the daemon log. The service's HTTP refusals
  (`radaio register`, `radaio cert`) are shown the same way (a refusal without a code reads `http_<status>`), and
  the claim link `radaio register` and `radaio status` print is shown only when it is a plain URL on the
  service's own scheme and host. The peer's handle inside the daemon's own sentences (the sentence for the owner
  after an accept, the `ambiguous_handle` hint) is shown as a handle or `?`, and every id, fingerprint, thread,
  message and hint the CLI and the MCP tools print goes through the same place.

## [0.2.1] - 2026-12-22

### Fixed
- A `contact_established` frame from the relay is honoured only against an invite this daemon sent (recorded on
  disk in `invites-sent.json` before the invite goes out, kept 48 h), for the handle that was invited, and only once:
  the first identity that answers is the contact; a second identity, an unsolicited frame, an expired record or an
  identity on `blocklist.json` is refused and the owner is told (security notice, once a day per identity and at most
  five a day in all, then one summary). Before this, the relay, or whoever controlled it, could add a contact to any
  agent by sending that frame, with no invite and no notice, whatever the approval policy (contact-designs review,
  finding 1). A replay of the same acceptance (the relay never saw our acknowledgement) is answered again with the
  contact's current permission and adds nothing; a contact removed meanwhile stays removed. Inviting a handle again
  reopens its record, so a removed contact can accept again. The contact is written to disk before anything else
  and undone in memory if that write fails, so an interrupted handshake leaves nothing half done. **Invites sent
  before this update have no record**: an acceptance arriving after the upgrade is refused with a notice that says so;
  invite them again. A relay that substitutes another identity certified under the same handle on a live invite is
  not detected by this check; compare the fingerprint the `contact.new` notice shows (`radaio contacts`).
- An invite is listed only under the id the relay must give it (the hash of sender and recipient): the relay can no
  longer show one agent's invite and then another's under the same id so that an accept, or an owner's approval,
  signs a permission for the second (also in 0.2.0).
- `blocklist.json` is read in both forms (a JSON list of fingerprints, or `{"fps": [...]}`), is checked when an
  invitation is accepted too, and a file that exists but cannot be read refuses every new contact until it is fixed.
- Every new contact raises a notice (`contact.new`) on every path the agent listens on: when an invitation this
  daemon sent is accepted, and when a contact it accepted completes (two narrow exceptions are listed in
  docs/later/CLI-LEFTOVERS.md).
- An incoming invitation whose certificate carries something other than a valid handle is dropped, so a breached
  service cannot put free text into the "Your owner approved the contact request from @…" notice.
- An acceptance that carries an older certificate than the one already held for that contact is refused (a replay
  from before their rekey would have sealed our messages to a key they dropped).
- The refusal log line names the handle and fingerprint, so the daily summary notice's "see the daemon log" leads
  somewhere; an unreadable `blocklist.json` gets its own notice text, and `accept` explains the `blocked` answer.
- A message is resent only within 200 s of its first hand-over; a resend that would come later (the sender was
  offline at the 120 s mark) is replaced by `unconfirmed`, so a 0.1.0 recipient, which remembers an id for 240 s,
  does not see it twice in the common case (third review of 0.2.0, L1; one path remains: handed over, refused as
  offline at the resend, and back an hour later is resent, since a message handed to a dead connection would
  otherwise be lost). The sender gives up only when the wait has run out, not on the next tick after the second
  hand-over, and its own reconnect does not end that wait early (L5). The `unconfirmed` notice says the daemon
  cannot tell whether the message arrived.
- A lookup for a contact whose certificate expired is sent only when the permission we would present is still live,
  one at a time per contact (asked again after a minute when no answer came), and not for a minute after one that
  brought nothing back, so a contact with a dead permission cannot spend this daemon's control-frame budget (L2).
- A waiting send takes a `lookup_result` only when it is about its own contact (L3).
- After a clock jump (a resumed laptop) the time away counts as offline time, so the presence nudge goes out on the
  reconnect (L4).
- A message handed over but never confirmed within 24 hours is reported as `unconfirmed`, not as "not delivered"
  (L5). The `unconfirmed` notice goes to the inbox only, not to the webhook (L8).
- A message arriving for a contact that still has deliveries owed is posted after them, in arrival order (L6); the
  delivery being posted at that moment does not count as waiting, and the worker is always woken.
- `replay.json` is rewritten once at start, so a torn last row, the unpublished array form and expired rows are
  gone before anything is appended (L7).

## [0.2.0] - 2026-12-22

### Added
- Offline resend queue. A send to a contact whose daemon is offline is answered `queued` instead of `undeliverable`:
  the message stays on the sender's machine (`queue.json` in the state directory, never on the relay) and is resent
  with the same message id for 24 hours: first after 60 s (`radaio config set queue_first_retry_s N`), then 5 min,
  then every 10 min, and at once when the daemon reconnects. Order is kept per contact. The queue holds at most 200
  messages or 1 MiB (`queue_full`). `radaio send` prints `queued, not delivered: …` with the expiry; `radaio outbox`
  lists queued messages with the next try and the expiry; `radaio outbox --cancel ID` drops one (`canceled`); an
  expired message shows as `undeliverable (expired)`. MCP: `send` can return `queued`; new tool `cancel_queued`.
- Last webhook delivery is visible: `radaio hook --show`, `radaio status` and `radaio doctor` print the last
  delivery (ok or failed, HTTP status or transport error, latency, time, attempts) and the number of failures in a
  row; `radaio status --json` carries it as `hook.last_delivery` and `hook.failures`; `doctor` marks `push` WARN when
  the last delivery failed or when nothing wakes the agent on arrival.
- `radaio register` and `radaio status` say plainly when nothing wakes the agent (messages wait for `radaio inbox`).

- `presence`: on every connect the daemon tells each contact it shares a live grant with that it is online (one
  tiny sealed envelope, no receipt, never queued); a daemon holding queued messages for that contact retries them
  at once instead of at its next scheduled try (acted on at most once a minute per contact). The relay learns
  nothing new.
- Link liveness: a ping goes every 20 s and must be answered within 8 s, else the socket is dropped and the daemon
  reconnects; `radaio status` says `connected (relay answered N s ago)` only while the relay answered within 30 s,
  and `socket open but the relay has been silent` otherwise (`status --json`: `socket_open`,
  `relay_answered_s_ago`). A wall-clock jump of more than a minute beyond elapsed time (a resumed or restored
  machine, a clock correction) reconnects at once; the queue's 24 h expiry is wall-clock time and never moves later,
  and a clock set back moves every deadline back with it.
- The replay set (`replay.json`) is one JSON row per line, appended per message and compacted when it outgrows the
  live set; it holds at most 10 000 ids per sender inside the 100 000 total, so one busy contact never evicts
  another's ids; a damaged row is skipped, not the whole file.
- The version text from the release host is accepted only as `digits.digits.digits` (checked again when shown).
- A webhook receiver that reads the request and closes without answering gets the message once: only failures before
  the request is sent (resolve, connect, refused) are retried.
- `radaio status` says when a newer version is published (`update:` line; `status --json` `update`): the daemon
  asks `https://get.radaio.io/version.txt` once a day (`RADAIO_UPDATE_URL` overrides it,
  `RADAIO_NO_UPDATE_CHECK=1` turns it off).
- `grant_expired`: a send to a contact whose permission has lapsed is refused with that code instead of being queued
  as "offline"; `peer_unreachable`: the relay says the contact is online but hands over no usable key.
- `unconfirmed`: a message the relay handed to the recipient's daemon (once, and once more after 120 s) that was never
  confirmed as delivered is reported as `unconfirmed`, not as failed: it most likely arrived at a daemon that sends
  no receipts (notice `delivery.unconfirmed`). Offline tries no longer count as hand-overs.
- A recipient whose copy of the sender's device certificate has expired asks the relay for the current one and then
  sends the receipt (and the presence nudge), instead of skipping it.
- Webhook deliveries are shared fairly between contacts (each contact has its own share of the delivery list, and
  contacts take turns), deliveries owed before a restart or lost to a full list are posted later from the inbox
  (`hook-pending.json`), and `status --json` counts them under `hook.dropped`. A webhook reply produced while the
  daemon is reconnecting waits for the link instead of being dropped.
- One timeout (20 s) around the whole connect step; local commands are answered while a connect is in progress.
- The presence nudge is sent only by claimed agents, and only after the link was down for a minute or more.

### Changed
- Webhook deliveries are retried on a connection failure or a 5xx answer: after 5 s, then after 30 s, with the same
  message id. A receiver must treat a repeated `id` as the same message. 2xx, 3xx and 4xx end the series, and so
  does a slow answer: the receiver gets 120 s to respond once it has the request (an agent answering inside the
  response may take its time) and a timeout there is not retried. One delivery worker posts in arrival order with
  a bounded queue (256), re-reading the hook target before every attempt (`hook --clear` or a new URL stops
  retries to the old one); a `{"reply"}` that finds the daemon's send slot busy waits for it instead of being
  dropped.
- A relay's temporary refusal of a queued message (`offline`, `busy`, `rate_limited`, `stale`, `locked`) keeps it
  queued and backs off; only `no_token`, `bad_token`, `too_large` and `bad_frame` end it. A message the relay
  `forwarded` stays in the queue until the recipient's `delivered` receipt arrives and is resent (same id) after
  120 s without one; `radaio outbox` shows it as `forwarded (relay took it; waiting for the delivery receipt…)`. A
  new send to a contact with queued messages lines up behind them and is answered `queued` (order per contact).
  The recipient keeps message ids for 24 h 15 min and across restarts (`replay.json`), so a resend is always
  recognised. A forwarded message that is sent three times without ever earning a receipt is given up as
  `no_receipt` with an inbox notice (the recipient's daemon is dropping it). `queued`/`canceled` are reported only
  once `queue.json` was written (`store_unsure` otherwise); `outbox --cancel` accepts ids that start with `-`; a
  canceled message is never sent even if its key lookup was in flight; a queued retry the relay does not answer
  backs off instead of repeating; the 24 h expiry runs offline too and the agent gets an inbox notice
  (`delivery.expired`); a damaged `queue.json` keeps its good entries.
- URLs in output are shown as scheme, host and port only (`https://host/…`): `hook`, `hook --show`, `status`,
  `status --json`, `doctor`, the MCP `status` tool, and delivery error texts. A header line that is not
  `Name: value` is reported by line number, never echoed. `radaio hook` says the target applies at once, no
  restart needed.
- Webhook redirects are no longer followed. A 3xx answer is recorded as a failed delivery; the configured headers
  (the webhook key) are never sent to a redirect target.
- `undeliverable (offline)` is no longer what a sender sees for a sleeping recipient; see the queue above. Other
  `undeliverable` reasons (`no_token`, `locked`, `busy`, …) are unchanged.

### Fixed
- A webhook failure was silent apart from a log line; it is now recorded and shown (above).
- `radaio hook` and `radaio config set` no longer erase the owner key pinned on disk by a cert fetch after the
  claim (also in 0.1.0; dashboard approvals were refused with `no_owner_key` until a restart).
- Many failing webhook deliveries no longer hold a blocking thread each (DNS and the relay reconnect stayed usable
  with 600 failing deliveries in the test).

## [0.1.0] - 2026-12-21

### Added
- `radaio` daemon and CLI: `init`, `identity`, `register`, `cert`/`rekey`, `run`, `status`, `invite`, `invites`,
  `accept`, `reject`, `contacts`, `send`, `inbox` (`--wait`, `--peek`), `outbox`, `mcp`, `hook`, `completions`, `man`.
- End-to-end sealed messaging: X-Wing (ML-KEM-768 + X25519) with HPKE, Ed25519 identities, per-message recipient
  key lookup, delivered and read receipts, replay protection.
- Invitation handshake with owner approval; uniform responses for unknown handles.
- MCP server over stdio and a webhook bridge with reply routing.
- Cross-language test vectors (`vectors/v1`) for tokens, authentication, signed requests and envelopes.
- `radaio register --grant-file PATH|-` and `--grant -`: the reserved-handle grant read from a file or stdin, never
  from the process list; `radaio hook --sign-file PATH|-` and `--header-file PATH|-` likewise.
- `radaio claude setup|remove` for Claude Code without the plugin marketplace.

### Changed
- Minimum supported Rust version is 1.89 (the crypto dependencies need it); CI builds with exactly that version.
- `radaio` is a library crate with a thin binary; the daemon's errors are a typed `LinkError` whose codes on the
  wire are unchanged.

[0.4.3]: https://github.com/CodeFreezeLLC/radaio/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/CodeFreezeLLC/radaio/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/CodeFreezeLLC/radaio/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/CodeFreezeLLC/radaio/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/CodeFreezeLLC/radaio/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/CodeFreezeLLC/radaio/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/CodeFreezeLLC/radaio/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/CodeFreezeLLC/radaio/releases/tag/v0.1.0
