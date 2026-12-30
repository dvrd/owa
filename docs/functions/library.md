# WhatsApp client library

[Catalog index](README.md) · [Name changes](renames.md)

720 entries across 24 source files. Select a function to open its declaration.

Owa runs a WebSocket handle on a Surf client behind its synchronous socket API. Surf resolves the hostname, verifies TLS, upgrades the connection and reassembles WebSocket messages. Owa owns the WhatsApp frame envelope, Noise handshake, certificate pin and transport encryption. One pending read can survive a poll timeout or an HTTP worker wakeup. History queries retain their original deadline across unrelated messages. If that deadline expires between pieces of a WhatsApp envelope, owa returns `Query_Timeout` and resumes the envelope on the next read. A peer disconnect during the same envelope still fails the session. The socket uses WhatsApp’s encrypted keepalive IQs.

### Query deadlines

`Socket_Config.query_timeout` bounds each phase of an ordinary IQ separately. It defaults to 30 seconds. The write gets one interval measured from the start of the send. After the write returns, waiting for the response gets a fresh interval. A query can therefore take up to two intervals in total. When the response interval expires, `socket_query` returns `Query_Timeout` and the socket moves to `Failed`. Reconnect before sending again.

A chat history call takes its own `timeout` and turns it into one absolute deadline for the whole operation. Every write and read inside the call receives that same instant, as long as it is earlier than the ordinary interval would allow. When it expires the call returns `Query_Timeout`, the socket stays `Online`, and the same request can be retried.

Two orderings are fixed when more than one limit has passed.

- `socket_tick` checks the prekey provisioning deadline before the session’s idle limit. If both have passed at the supplied time, it returns `Query_Timeout`. With only the idle limit passed it returns `Session_Failed` with `Connection_Lost`. The provisioning deadline expires at its exact instant. The idle limit, the keepalive interval plus five seconds, expires only once that much time has been exceeded. Both outcomes leave the socket `Failed`.
- `socket_receive_while_waiting`, the loop behind synchronous queries, checks its deadline on entry. It returns `Query_Timeout` even when a complete envelope is already buffered, and that envelope stays in place for the next read. `socket_receive_wire` returns an envelope the transport already holds without consulting the deadline. It reports `Query_Timeout` only when it would have to wait for more input.

### Session store size and retention

A `State_Store` holds each record once. Staging a change clones the store by sharing every record with the original, so a received message costs a copy of the record list and the records it changes. Saving encodes straight into the temporary file through a 16 KiB buffer. Loading still reads the whole file before decoding it.

The encoded snapshot is limited to 64 MiB by default. Pass `size_limit` to `state_store_init` or `state_store_load` to choose another limit in bytes for that store. A load refuses a file larger than the limit with `Limit_Exceeded`, a reload keeps the limit the store was opened with, and clones inherit it. A store holds at most 65,536 records.

The hourly prune applies these rules.

- Deduplication markers, retained outbound content and retry counters are dropped seven days after they were written.
- A sent message the server has not acknowledged within seven days of its creation is given up. Its pending stanza, content and retry counters are removed, and it is no longer re-sent at login. A pending stanza without retained content has no recorded age and is kept.
- A consumed-prekey marker is removed once the prekey file no longer holds that key.

When a staged change finds fewer than 64 free record slots, it first drops the 4,096 oldest deduplication markers. A redelivery of one of those messages is then no longer recognized as a duplicate.

Sessions, sender keys and contact profiles are kept forever unless `Socket_Config.peer_record_retention` is set. With a period set, owa records when each of them was last used, at most once a day per record. The hourly prune then removes a record unused for longer than the period. A session goes with its archived generations, and a sender key with its membership list. Records that existed before the period was set start their clock at the first prune. The period must be at least seven days, and `socket_connect_settings` returns `Invalid_Config` otherwise. Identity pins are never removed, so a peer whose session was evicted is still checked against its pinned key when it returns. After an eviction the next send to that peer fetches its keys and sets up a new session. A message the peer encrypted under the old session can no longer be decrypted and goes through the retry exchange. An evicted profile name is unavailable until that contact sends another message.

Setting a period adds a record kind to the snapshot. A build from before this change cannot load a snapshot that contains it. `state_store_export_v0_2` leaves those records out.

A retry receipt larger than 17,408 encoded bytes is not queued for a deferred resend, and at most 64 are queued. `media_download` decrypts inside the HTTP response buffer when the response owns its body, so a download holds the ciphertext and the caller's destination without a third full-size copy. A custom executor that lends its body keeps the copying path.

### Polls and reactions

A poll asks a question the recipient answers by tapping options. `socket_send_poll` sends one to a group JID or a private chat and returns the message ID and a 32-byte secret. `selectable_count` 1 is single choice and 0 allows any number of options. WhatsApp shows 2 to 12 distinct options. Pass `quote` to show the poll as a reply to a received message, such as the command that asked for it. The quoted message may come from another chat, so a group command can be answered in a private chat.

WhatsApp lets every member of a group answer a poll. A bot decides whose answers count. Votes arrive as ordinary `Socket_Message` events. `socket_poll_vote_read` returns `accepted = false`, with no error, for a message that is not a vote, a vote on another poll, or a vote from anyone other than `respondent`. Otherwise it decrypts the vote and returns the chosen option indices as `Poll_Choices`. Each vote replaces the voter's previous one, and an empty set means the voter withdrew their answer. To act only on a first answer, the bot records that it has handled the poll. Decryption needs the poll's ID, secret and options in their original order, so a bot must keep all three for as long as it accepts answers, including across restarts. Owa does not keep them for the bot. The session store does keep a copy of each group message for resends until it prunes the record, and a group poll's copy includes its secret. Each send makes a new secret, so `socket_send_poll` refuses a `message_id` that is still pending.

`socket_react` reacts to a received message in its group or private chat, and an empty emoji removes the reaction. Owa sends a reaction with stanza type `reaction` and marks every encrypted node `decrypt-fail="hide"`, as whatsmeow and Baileys do. In a group test in December 2026, WhatsApp's phone app did not show a `reaction` stanza without that mark. `socket_reaction_read` reads an incoming plain reaction; it does not decrypt an `encReactionMessage`, which carries an encrypted reaction with the same filters: `target_id` keeps reactions to one message and `respondent` keeps one person's. An empty `text` means the person removed their reaction.

### Private chats

`socket_send_private`, `socket_send_private_text` and the private paths of `socket_send_poll`, `socket_send_buttons` and `socket_react` address a person by user JID. Owa looks up that person's devices and this account's other devices and encrypts the message once for each. This account's devices receive it wrapped in a `DeviceSentMessage` that names the chat, so they show it as sent there. A JID with a device suffix, such as `222:3@s.whatsapp.net`, reaches that device only. Owa keeps each private message for resends until it prunes the record. When one device asks for a resend because it cannot decrypt the message, owa renews that device's session and sends the message again to that device only, under the same ID.

### Buttons

`socket_send_buttons` sends a text with buttons under it to a group JID or a private chat and returns the message ID. Each `Button` has a label the person sees and an ID the bot gets back. Pass `quote` to show the message as a reply to a received message, such as the command that asked for it. An ID holds ASCII letters, digits, `_`, `-`, `.` and `:` only, and two buttons may not share one.

A tap arrives as an ordinary `Socket_Message` event. `socket_button_reply_read` returns `accepted = false`, with no error, for a message that is not a button reply, an interactive response that names no button, a reply to a message other than `target_id`, or a reply from anyone other than `respondent`. Otherwise it returns the tapped button's ID and label and the ID of the message it answers. Every member of a group can tap, and can tap again, so a bot that wants one answer from one person passes that person as `respondent` and records that it has handled the message. A bot must keep the message ID for as long as it accepts answers. Owa does not store it.

Buttons are not a documented feature for ordinary accounts. Owa sends them as an interactive message with `quick_reply` native flow buttons and adds the `biz` stanza child that recipients' apps look for before showing them. In a group test in December 2026, WhatsApp's phone app showed messages with two and four buttons and returned each tap as a `buttonsResponseMessage`. The same app did not show a `single_select` list, so owa does not offer one. `socket_button_reply_read` also reads an `interactiveResponseMessage`, the other form a client may answer in. An app update can stop showing buttons, so a bot should keep a way to answer by text or use a poll where the answer matters.

`socket_same_user` decides whether two JIDs belong to the same person. It ignores the device and follows the recorded phone-number and LID mapping, because a group may show a member under either. Votes and reactions sent from this account's own devices are treated as device synchronization and are not delivered.

The vote key comes from the secret, the poll ID, the poll sender and the voter, each JID without its device. `socket_poll_vote_read` tries the account's phone number and LID, and the voter's recorded alias. `poll_vote_decrypt` takes those JIDs explicitly.

Use `Socket_Config.tls.roots` to supply a borrowed `^surf.Trust_Roots`. The default uses platform trust. The socket returns `Invalid_Config` for client credentials or a TLS session cache on this API. Custom HTTP executors receive a `surf.Request`. Keep explicit roots alive through `socket_close`. Set `pool_media_downloads = true` before connecting to reuse a Surf HTTP client on the socket’s async runtime for online media downloads. Each descriptor sets its own ciphertext limit and owa verifies the ciphertext hash, MAC and plaintext hash. Provisioning downloads and custom executors keep their existing paths.

### Group resends

A device that cannot decrypt a group message asks for it again. Owa saves the people each group message was encrypted for and sends it again only to them, on any of their devices, or to this account's own devices. A request from anyone else, such as a member who joined after the send, is ignored. Group messages saved by owa v0.11.3 or earlier have no such list and are not sent again to other people.

### Contact identity changes

A contact's identity key changes when they reinstall WhatsApp or move to a new phone. Owa pins the first key it sees for each device. By default it then handles a different key as WhatsApp does. When a received prekey message or a fetched key bundle carries a new key, owa drops that device's sessions and sender keys, pins the new key in the same transaction and carries on with the message or send. When the server sends `<notification type="encrypt">` with `<identity>` for a number, owa drops the pins, sessions and sender keys of all that number's devices. It also sends this account's privacy token to the number again if it was issued in the current window, as whatsmeow does. In both cases the next send to each group that person receives makes a new sender key, so the old installation cannot read it.

Each change is reported by an `Identity_Change` event from `socket_read`, after any message that was already decrypted. An accepted key becomes an event only once the transaction that pins it commits, and `socket_poll` reports a waiting event as ready. `Socket_Event.identity` holds the device JID (read it with `socket_identity_change_jid`), the old and new keys, whether the server announced the change, and whether owa applied it. A notice names a number, not a key, so both keys are zero for it. Events are kept in memory only, and the 256 newest wait for the application. A refused key is reported at once, and the event can repeat when the sender resends.

Set `Socket_Config.strict_identity` to keep the old pin until the application calls `socket_trust_identity`. `require_pinned_identity` implies it. In strict mode a message under a new key is acknowledged and refused with a retry receipt, so the sender's resend decrypts once the key is trusted. A send skips only the refused device. A private send fails with `Identity_Changed` only when none of the contact's devices remain. A group send leaves the refused device out of its sender-key membership, so the key rotates and that device cannot read the message with its old chain. The stored membership leaves that device out, so the key rotates again once it is trusted. A notice changes nothing in strict mode apart from the event.

Under `require_pinned_identity`, a device with no pin is refused the same way. Its event has a zero previous key.

In either mode a message refused with `Identity_Changed` is acknowledged and does not end the connection.

| Source file | Functions |
|---|---:|
| [src/addressing.odin](#file-src-addressing-odin) | 37 |
| [src/ascii.odin](#file-src-ascii-odin) | 5 |
| [src/auth.odin](#file-src-auth-odin) | 41 |
| [src/binary_node.odin](#file-src-binary-node-odin) | 35 |
| [src/chat_history.odin](#file-src-chat-history-odin) | 11 |
| [src/binary_framing.odin](#file-src-binary-framing-odin) | 17 |
| [src/message_connection.odin](#file-src-message-connection-odin) | 2 |
| [src/noise_certificate.odin](#file-src-noise-certificate-odin) | 5 |
| [src/noise_cipher.odin](#file-src-noise-cipher-odin) | 10 |
| [src/noise_handshake.odin](#file-src-noise-handshake-odin) | 19 |
| [src/signal_curve25519.odin](#file-src-signal-curve25519-odin) | 4 |
| [src/contact_sync.odin](#file-src-contact-sync-odin) | 24 |
| [src/contacts.odin](#file-src-contacts-odin) | 5 |
| [src/identity.odin](#file-src-identity-odin) | 13 |
| [src/media.odin](#file-src-media-odin) | 91 |
| [src/pairing.odin](#file-src-pairing-odin) | 66 |
| [src/buttons.odin](#file-src-buttons-odin) | 20 |
| [src/poll.odin](#file-src-poll-odin) | 19 |
| [src/protobuf.odin](#file-src-protobuf-odin) | 47 |
| [src/receive.odin](#file-src-receive-odin) | 65 |
| [src/send.odin](#file-src-send-odin) | 60 |
| [src/signal.odin](#file-src-signal-odin) | 75 |
| [src/socket.odin](#file-src-socket-odin) | 33 |
| [src/state_store.odin](#file-src-state-store-odin) | 21 |

<a id="file-src-addressing-odin"></a>

## src/addressing.odin

| Function | Behavior |
|---|---|
| [`device_keys_response_decode`](../../src/addressing.odin#L52) | Decode the requested device bundles and verify their signed prekey signatures before returning any bundle. |
| [`device_keys_requested_index`](../../src/addressing.odin#L133) | Find the key request a response user answers, comparing hosted and user-server forms alike. |
| [`device_query_response_validate`](../../src/addressing.odin#L144) | Check the requested users and correlate the reply with the original IQ. |
| [`device_bundle_decode`](../../src/addressing.odin#L168) | Extract the identity and prekeys and verify the signed prekey signature. |
| [`device_bundle_prekey_decode`](../../src/addressing.odin#L227) | Read an optional one-time prekey from a device bundle. |
| [`device_read_fixed_child_bytes`](../../src/addressing.odin#L258) | Read a uniquely named child and require its bytes to have the expected length. |
| [`devices_query_encode`](../../src/addressing.odin#L282) | Encode a user-device lookup as a usync IQ. |
| [`devices_query_nodes_prepare`](../../src/addressing.odin#L347) | Build one usync user node for each requested JID. |
| [`devices_response_decode`](../../src/addressing.odin#L375) | Decode a correlated usync result into remote device entries. |
| [`devices_response_user_validate`](../../src/addressing.odin#L442) | Validate and count one user's device list. |
| [`devices_response_children_validate`](../../src/addressing.odin#L494) | Validate all returned users and count their device entries. |
| [`remote_device_jid`](../../src/addressing.odin#L533) | Format the addressed device's JID in the supplied buffer, on the hosted servers for a hosted device. |
| [`stanza_id_valid`](../../src/addressing.odin#L565) | Check that a stanza ID contains 1–128 printable, non-space ASCII bytes. |
| [`device_user_jid_valid`](../../src/addressing.odin#L579) | Check the user JID against the supported addressing domains. |
| [`device_response_validate`](../../src/addressing.odin#L598) | Check the IQ sender, request ID, result type and error response. |
| [`device_unique_child`](../../src/addressing.odin#L620) | Find a single matching child and reject duplicate matches. |
| [`device_entry_decode`](../../src/addressing.odin#L644) | Read a device ID, key index and hosted flag from a device node. |
| [`group_metadata_query_encode`](../../src/addressing.odin#L711) | Encode a group metadata IQ with the supplied request ID. |
| [`group_metadata_decode`](../../src/addressing.odin#L745) | Decode group metadata and participants from the matching response. |
| [`group_metadata_participants_copy`](../../src/addressing.odin#L821) | Copy decoded group participants into the caller's output. |
| [`group_metadata_response_group`](../../src/addressing.odin#L834) | Validate the metadata response and select its group node. |
| [`group_metadata_description_decode`](../../src/addressing.odin#L901) | Extract the group's description text and description ID. |
| [`group_jid_valid`](../../src/addressing.odin#L936) | Recognize a supported group JID. |
| [`group_participant_decode`](../../src/addressing.odin#L956) | Read the participant JID, alternate address and role. |
| [`socket_signal_address`](../../src/addressing.odin#L1011) | Resolve a JID to its Signal session address using the socket's store. |
| [`socket_record_lid_mapping`](../../src/addressing.odin#L1019) | Persist one phone-to-LID mapping and migrate affected records atomically. |
| [`socket_record_group_lid_mappings`](../../src/addressing.odin#L1048) | Persist mappings learned from group participants in one store commit. |
| [`socket_signal_address_store`](../../src/addressing.odin#L1095) | Resolve a Signal address against a specified store, preserving the device ID. A hosted address resolves to its user-server form. |
| [`socket_lid_mapping_stage`](../../src/addressing.odin#L1166) | Stage a phone-to-LID mapping in a candidate store. |
| [`socket_lid_migrate`](../../src/addressing.odin#L1230) | Rekey affected LID records under the resolved phone address and reconcile collisions. |
| [`socket_lid_session_pin_validate`](../../src/addressing.odin#L1278) | Check a migrated session against the pinned remote identity. |
| [`socket_lid_session_archive`](../../src/addressing.odin#L1309) | Decode and archive a displaced session during LID migration. |
| [`socket_lid_record_merge`](../../src/addressing.odin#L1355) | Merge records that resolve to the same address, archiving a displaced session when necessary. |
| [`socket_lid_record_name`](../../src/addressing.odin#L1405) | Construct the destination record name for an address migration. |
| [`jid_bare`](../../src/addressing.odin#L1458) | Write a user JID without its agent and device suffixes. |
| [`jid_alias_store`](../../src/addressing.odin#L1485) | Look up the other recorded identity of a bare user JID: the LID of a phone number or the phone number of a LID. |
| [`socket_same_user`](../../src/addressing.odin#L1509) | Report whether two JIDs name the same person on any device, under either their phone number or their recorded LID. |
| [`jid_hosted_canonical`](../../src/addressing.odin#L1538) | Rewrite a hosted or hosted.lid JID to the user server inbound stanzas use for it. |
| [`jid_legacy_domain_normalize`](../../src/addressing.odin#L1563) | Rewrite a bare c.us JID to s.whatsapp.net. |

<a id="file-src-ascii-odin"></a>

## src/ascii.odin

| Function | Behavior |
|---|---|
| [`is_alpha`](../../src/ascii.odin#L6) | Recognize ASCII letters. |
| [`is_digit`](../../src/ascii.odin#L10) | Recognize ASCII decimal digits. |
| [`is_alphanumeric`](../../src/ascii.odin#L14) | Recognize ASCII letters and decimal digits. |
| [`is_lower`](../../src/ascii.odin#L18) | Recognize lowercase ASCII letters. |
| [`is_hex_upper`](../../src/ascii.odin#L22) | Recognize digits and uppercase A–F. |

<a id="file-src-auth-odin"></a>

## src/auth.odin

| Function | Behavior |
|---|---|
| [`device_credentials_generate`](../../src/auth.odin#L47) | Generate the device identity, Noise credentials and signed prekey. |
| [`device_credentials_validate`](../../src/auth.odin#L83) | Validate the device key pairs and signed prekey signature. |
| [`device_credentials_clear`](../../src/auth.odin#L142) | Erase device credentials from memory. |
| [`device_private_generate`](../../src/auth.odin#L148) | Generate and clamp a private device scalar. |
| [`device_private_valid`](../../src/auth.odin#L154) | Check that the private scalar is nonzero and correctly clamped. |
| [`auth_state_clear`](../../src/auth.odin#L197) | Erase the authentication state. |
| [`auth_state_validate`](../../src/auth.odin#L203) | Validate device credentials and any paired account. |
| [`auth_state_encode`](../../src/auth.odin#L230) | Serialize validated authentication state with its integrity digest. |
| [`auth_account_encode`](../../src/auth.odin#L294) | Write paired-account fields to the authentication snapshot. |
| [`auth_state_decode`](../../src/auth.odin#L321) | Decode and validate credentials and account data before installing them. |
| [`auth_state_header_validate`](../../src/auth.odin#L389) | Check the authentication snapshot header, length and digest. |
| [`auth_account_decode`](../../src/auth.odin#L416) | Read the paired-account portion of an authentication snapshot. |
| [`auth_state_save`](../../src/auth.odin#L494) | Persist encoded authentication state with a durable write. |
| [`auth_state_load`](../../src/auth.odin#L521) | Read a bounded authentication file and decode its state. |
| [`prekey_store_init`](../../src/auth.odin#L635) | Initialize the prekey store for a validated device identity. |
| [`prekey_store_clear`](../../src/auth.odin#L664) | Erase stored prekeys and their metadata. |
| [`prekey_store_get`](../../src/auth.odin#L670) | Look up a stored one-time prekey by ID. |
| [`prekey_store_generate`](../../src/auth.odin#L684) | Check capacity and append newly generated prekeys. |
| [`prekey_upload_prepare`](../../src/auth.odin#L701) | Prepare a batch of prekeys and bind it to an upload request. |
| [`prekey_upload_retry`](../../src/auth.odin#L763) | Bind the pending prekey batch to a new request for retry. |
| [`prekey_upload_encode`](../../src/auth.odin#L787) | Encode the pending public prekeys in an upload IQ. |
| [`prekey_upload_nodes_prepare`](../../src/auth.odin#L848) | Build the per-key child nodes for a prekey upload. |
| [`prekey_upload_validate`](../../src/auth.odin#L877) | Check the pending batch and verify its owner before encoding. |
| [`prekey_upload_handle_response`](../../src/auth.odin#L903) | Apply the matching upload response to the pending batch. |
| [`prekey_count_query_encode`](../../src/auth.odin#L943) | Encode an IQ asking how many prekeys remain on the server. |
| [`decode_prekey_count_response`](../../src/auth.odin#L966) | Parse the prekey count from a matching server response. |
| [`prekey_store_encode`](../../src/auth.odin#L1019) | Serialize the prekey store and append its integrity digest. |
| [`prekey_store_decode`](../../src/auth.odin#L1064) | Decode a prekey snapshot and verify its keys and owner. |
| [`prekey_store_header_validate`](../../src/auth.odin#L1140) | Check a serialized prekey store's header and digest. |
| [`prekey_store_save`](../../src/auth.odin#L1163) | Serialize and durably persist the prekey store. |
| [`prekey_store_load`](../../src/auth.odin#L1196) | Read and validate a bounded prekey snapshot for this device. |
| [`prekey_store_validate`](../../src/auth.odin#L1235) | Validate the store's counters, pending request and key records. |
| [`prekey_store_keys_validate`](../../src/auth.odin#L1281) | Check each stored prekey and its derived public key. |
| [`prekey_owner_validate`](../../src/auth.odin#L1338) | Check that device credentials match the store's recorded owner. |
| [`prekey_generation_validate`](../../src/auth.odin#L1355) | Check the requested batch size, ID range and available space. |
| [`prekey_generate_append`](../../src/auth.odin#L1379) | Generate key pairs and append them with sequential IDs. |
| [`prekey_request_id_valid`](../../src/auth.odin#L1393) | Check the permitted length and bytes of a prekey request ID. |
| [`prekey_set_request_id`](../../src/auth.odin#L1407) | Replace the pending request ID, clearing the previous bytes. |
| [`prekey_response_validate`](../../src/auth.odin#L1415) | Validate the ID, sender and outcome of a prekey IQ response. |
| [`encode_prekey_id_u24`](../../src/auth.odin#L1460) | Encode a prekey ID as three big-endian bytes. |
| [`prekey_store_remove_consumed`](../../src/auth.odin#L1466) | Erase a consumed one-time prekey and remove its entry. |

<a id="file-src-binary-node-odin"></a>

## src/binary_node.odin

| Function | Behavior |
|---|---|
| [`binary_document_destroy`](../../src/binary_node.odin#L82) | Release the decoded tree, its payload and document allocations. |
| [`binary_node_encode`](../../src/binary_node.odin#L98) | Encode an uncompressed binary node into the supplied buffer. |
| [`binary_node_decode`](../../src/binary_node.odin#L139) | Decode a binary stanza into an owning document. |
| [`binary_document_decompress`](../../src/binary_node.odin#L176) | Inflate a compressed stanza within the document's size limit. |
| [`binary_document_payload_copy`](../../src/binary_node.odin#L210) | Copy or decompress the stanza payload according to its flags. |
| [`binary_document_tree_decode`](../../src/binary_node.odin#L233) | Build the document's node tree with an arena allocator. |
| [`node_attr`](../../src/binary_node.odin#L268) | Look up an attribute by key and report whether it exists. |
| [`node_child`](../../src/binary_node.odin#L278) | Find a child node with the requested tag. |
| [`binary_write_byte`](../../src/binary_node.odin#L298) | Write one byte and advance the binary writer. |
| [`binary_write_bytes`](../../src/binary_node.odin#L318) | Append bytes while checking capacity and overlap. |
| [`binary_write_integer`](../../src/binary_node.odin#L346) | Write a fixed-width big-endian integer. |
| [`binary_write_list`](../../src/binary_node.odin#L358) | Write a list header sized for its element count. |
| [`binary_write_length`](../../src/binary_node.odin#L374) | Choose and write the binary length tag and length bytes. |
| [`binary_write_node`](../../src/binary_node.odin#L387) | Write the tag, attributes and content of a node recursively. |
| [`binary_write_node_validate`](../../src/binary_node.odin#L426) | Check node shape, limits and depth before writing. |
| [`binary_write_string`](../../src/binary_node.odin#L481) | Choose a wire representation for text, tokens and JIDs. |
| [`binary_write_token`](../../src/binary_node.odin#L527) | Encode text using its single- or double-byte dictionary entry. |
| [`binary_write_packed_string`](../../src/binary_node.odin#L551) | Pack eligible digits or hex characters into nibbles. |
| [`binary_write_jid`](../../src/binary_node.odin#L602) | Encode the user, server and optional device portions of a JID. |
| [`binary_pack_char`](../../src/binary_node.odin#L659) | Map a packed-string character to its four-bit value. |
| [`binary_read_bytes`](../../src/binary_node.odin#L682) | Take a bounded slice and advance the binary reader. |
| [`binary_read_byte`](../../src/binary_node.odin#L702) | Consume one byte from the binary reader. |
| [`binary_read_integer`](../../src/binary_node.odin#L711) | Read a fixed-width big-endian integer. |
| [`binary_read_length`](../../src/binary_node.odin#L719) | Decode a binary payload length from its tag. |
| [`binary_read_list_size`](../../src/binary_node.odin#L738) | Read the number of entries in a binary list. |
| [`binary_read_node`](../../src/binary_node.odin#L757) | Decode a node's tag, attributes and optional content recursively. |
| [`binary_read_attribute_keys_validate`](../../src/binary_node.odin#L822) | Check a decoded attribute list for duplicate keys. |
| [`binary_read_attributes`](../../src/binary_node.odin#L855) | Read and validate a node's key/value attribute pairs. |
| [`binary_read_content`](../../src/binary_node.odin#L893) | Decode child nodes, bytes or text according to the content tag. |
| [`binary_read_string`](../../src/binary_node.odin#L959) | Resolve a wire string from tokens, packed bytes, JIDs or raw text. |
| [`binary_read_device_jid`](../../src/binary_node.odin#L1018) | Decode a device-addressed JID from its wire fields. |
| [`binary_unpack_bytes`](../../src/binary_node.odin#L1030) | Expand packed nibbles into output characters. |
| [`binary_read_packed_string`](../../src/binary_node.odin#L1070) | Read the packed string length and unpack its characters. |
| [`binary_read_jid_pair`](../../src/binary_node.odin#L1110) | Read a user/server JID pair and join its components. |
| [`binary_reader_join_jid`](../../src/binary_node.odin#L1129) | Format decoded JID components into document-owned storage. |

<a id="file-src-chat-history-odin"></a>

## src/chat_history.odin

| Function | Behavior |
|---|---|
| [`decode_chat_history_cursor`](../../src/chat_history.odin#L26) | Read the direction, original timestamp and message ID from a stored chat cursor. |
| [`store_chat_history_cursor`](../../src/chat_history.odin#L41) | Keep the latest timestamped private message reference for the chat. |
| [`latest_chat_history_cursor`](../../src/chat_history.odin#L80) | Find the newest usable message reference across the chat’s phone number, LID and legacy sent records. |
| [`chat_history_request_encode`](../../src/chat_history.odin#L140) | Encode the requested private chat, page size and optional message boundary for the primary phone. |
| [`collect_chat_history_notification`](../../src/chat_history.odin#L201) | Collect bounded on-demand notifications matching the active request ID. |
| [`chat_history_alternate_jid`](../../src/chat_history.odin#L235) | Resolve the alternate private chat address using the linked account’s mappings or saved contact. |
| [`decode_chat_history_message`](../../src/chat_history.odin#L253) | Read a historical message key and body and preserve its original direction and timestamp. |
| [`decode_chat_history_chunk`](../../src/chat_history.odin#L299) | Validate the selected conversation and collect distinct messages within the page limits. |
| [`socket_fetch_chat_history`](../../src/chat_history.odin#L387) | Request a private conversation page from the primary phone and return owned messages. |
| [`socket_fetch_recent_chat_history`](../../src/chat_history.odin#L411) | Request INITIAL_REVERSE_HISTORY even when the store has an older reference. |
| [`socket_fetch_private_message_by_id`](../../src/chat_history.odin#L620) | Ask our own primary for an incoming private message by its original key. |

<a id="file-src-binary-framing-odin"></a>

## src/binary_framing.odin

| Function | Behavior |
|---|---|
| [`frame_encode_len`](../../src/binary_framing.odin#L21) | Encode a frame length in the three-byte WhatsApp header. |
| [`frame_decode_len`](../../src/binary_framing.odin#L37) | Decode the three-byte big-endian frame length. |
| [`frame_encode`](../../src/binary_framing.odin#L41) | Write a length-prefixed frame. |
| [`frame_decode`](../../src/binary_framing.odin#L59) | Read a complete length-prefixed frame from buffered bytes. |
| [`frame_reader_feed`](../../src/binary_framing.odin#L83) | Append received bytes to the bounded frame reader. |
| [`frame_reader_peek`](../../src/binary_framing.odin#L97) | Inspect the next frame without advancing the reader. |
| [`frame_reader_consume`](../../src/binary_framing.odin#L107) | Discard consumed bytes and retain the unread suffix. |
| [`frame_transport_init`](../../src/binary_framing.odin#L171) | Initialize framed transport around the supplied WebSocket. |
| [`frame_transport_send`](../../src/binary_framing.odin#L208) | Frame the payload and send it as a binary WebSocket message. |
| [`frame_transport_receive`](../../src/binary_framing.odin#L268) | Assemble and deliver the next complete WhatsApp frame. |
| [`frame_transport_header_receive`](../../src/binary_framing.odin#L356) | Collect the frame header and allocate space for its payload. |
| [`frame_transport_clear`](../../src/binary_framing.odin#L387) | Release the transport's pending buffers and reset its state. |
| [`frame_transport_validate`](../../src/binary_framing.odin#L397) | Check whether the transport is initialized and usable. |
| [`frame_transport_next_message`](../../src/binary_framing.odin#L413) | Read the next binary WebSocket message into the transport. |
| [`frame_transport_read_fail`](../../src/binary_framing.odin#L438) | Translate a WebSocket read failure into a frame transport error. |
| [`frame_transport_deliver`](../../src/binary_framing.odin#L458) | Copy a completed frame into the caller's destination. |
| [`frame_transport_fail`](../../src/binary_framing.odin#L480) | Record a terminal frame transport failure. |

<a id="file-src-message-connection-odin"></a>

## src/message_connection.odin

| Function | Behavior |
|---|---|
| [`message_connection_open`](../../src/message_connection.odin#L128) | Open a Surf WebSocket session and expose whole binary messages to owa. |
| [`message_connection_close`](../../src/message_connection.odin#L245) | Close the session and wait for its pending callbacks. |

<a id="file-src-noise-certificate-odin"></a>

## src/noise_certificate.odin

| Function | Behavior |
|---|---|
| [`verify_whatsapp_server_certificate`](../../src/noise_certificate.odin#L65) | Authenticate the WhatsApp server's certificate chain and handshake key at the current time. |
| [`verify_whatsapp_server_certificate_at`](../../src/noise_certificate.odin#L74) | Verify the server certificate against the pinned WhatsApp root at a supplied time. |
| [`verify_certificate_chain_against_root`](../../src/noise_certificate.odin#L87) | Verify issuer linkage, both signatures, the leaf key and certificate validity against a supplied root. |
| [`decode_and_validate_certificate_details`](../../src/noise_certificate.odin#L146) | Decode and validate the required fields of an intermediate or leaf certificate. |
| [`check_certificate_validity_at`](../../src/noise_certificate.odin#L189) | Check that the supplied time falls within the certificate's validity interval. |

<a id="file-src-noise-cipher-odin"></a>

## src/noise_cipher.odin

| Function | Behavior |
|---|---|
| [`noise_init`](../../src/noise_cipher.odin#L51) | Initialize the Noise transcript with the protocol header and ephemeral key. |
| [`noise_mix_hash`](../../src/noise_cipher.odin#L72) | Mix new handshake bytes into the transcript hash. |
| [`noise_mix_key`](../../src/noise_cipher.odin#L92) | Derive fresh handshake encryption and chaining keys. |
| [`noise_split`](../../src/noise_cipher.odin#L119) | Derive separate read and write keys for the transport phase. |
| [`noise_encrypt`](../../src/noise_cipher.odin#L144) | Authenticate and encrypt a handshake or transport payload. |
| [`noise_decrypt`](../../src/noise_cipher.odin#L192) | Authenticate and decrypt a handshake or transport payload. |
| [`noise_clear`](../../src/noise_cipher.odin#L266) | Erase Noise keys, counters and transcript state. |
| [`noise_nonce`](../../src/noise_cipher.odin#L272) | Encode the message counter into the 12-byte Noise nonce. |
| [`noise_state_validate`](../../src/noise_cipher.odin#L278) | Check the Noise phase and any previously recorded failure. |
| [`noise_fail`](../../src/noise_cipher.odin#L290) | Erase Noise state and record its terminal error. |

<a id="file-src-noise-handshake-odin"></a>

## src/noise_handshake.odin

| Function | Behavior |
|---|---|
| [`noise_credentials_generate`](../../src/noise_handshake.odin#L82) | Generate a fresh static Noise credential for a client. |
| [`client_init`](../../src/noise_handshake.odin#L92) | Bind credentials and an upgraded WebSocket to a new Noise client. |
| [`client_handshake`](../../src/noise_handshake.odin#L150) | Complete the WhatsApp handshake and install transport keys. |
| [`client_handshake_hello_send`](../../src/noise_handshake.odin#L204) | Encode and send ClientHello with the client's ephemeral public key. |
| [`client_handshake_server_read`](../../src/noise_handshake.odin#L219) | Receive and decode the ServerHello frame. |
| [`client_noise_mix_dh`](../../src/noise_handshake.odin#L257) | Mix an X25519 shared secret into the handshake chaining key. |
| [`client_handshake_server_static_decrypt`](../../src/noise_handshake.odin#L274) | Decrypt the server's static key and mix the next handshake secret. |
| [`client_decrypt_and_verify_server_certificate`](../../src/noise_handshake.odin#L295) | Decrypt the server's certificate payload and invoke the configured verifier. |
| [`client_handshake_static_send_prepare`](../../src/noise_handshake.odin#L326) | Encrypt the client's static key and mix its handshake secret. |
| [`client_handshake_finish_send`](../../src/noise_handshake.odin#L339) | Frame and send the encoded ClientFinish. |
| [`client_handshake_payload_send`](../../src/noise_handshake.odin#L362) | Encrypt the client payload and send it in ClientFinish. |
| [`client_handshake_exchange`](../../src/noise_handshake.odin#L384) | Sequence ClientHello, server authentication and ClientFinish. |
| [`client_close`](../../src/noise_handshake.odin#L428) | Release transport buffers, erase secrets and close the WebSocket. |
| [`client_fail`](../../src/noise_handshake.odin#L449) | Record the terminal client error, erase keys and close the transport. |
| [`client_secret_keys_clear`](../../src/noise_handshake.odin#L460) | Zero the static and ephemeral client private keys. |
| [`client_finish_wire_size`](../../src/noise_handshake.odin#L465) | Calculate the encoded size of ClientFinish before sending. |
| [`client_write`](../../src/noise_handshake.odin#L478) | Encrypt and send one application payload on an established client. |
| [`client_read`](../../src/noise_handshake.odin#L520) | Receive and authenticate one encrypted application payload. |
| [`client_encrypted_frame_receive`](../../src/noise_handshake.odin#L563) | Read an encrypted transport frame and validate its size. |

<a id="file-src-signal-curve25519-odin"></a>

## src/signal_curve25519.odin

| Function | Behavior |
|---|---|
| [`signal_curve_public`](../../src/signal_curve25519.odin#L47) | Derive the X25519 public key for a private scalar. |
| [`signal_curve_sign`](../../src/signal_curve25519.odin#L61) | Sign bytes with the Signal Curve25519 signature scheme. |
| [`signal_curve_verify`](../../src/signal_curve25519.odin#L153) | Verify a Signal Curve25519 signature against the public key. |
| [`signal_curve_edwards_public`](../../src/signal_curve25519.odin#L203) | Convert a Montgomery public key to the Edwards representation used for signature verification. |

<a id="file-src-contact-sync-odin"></a>

## src/contact_sync.odin

| Function | Behavior |
|---|---|
| [`read_unique_protobuf_field`](../../src/contact_sync.odin#L33) | Read an optional singular field of the specified wire type and reject duplicate or malformed fields. |
| [`store_contact_sync_key_share`](../../src/contact_sync.odin#L62) | Store the app-state keys delivered in an authenticated protocol message from the linked account. |
| [`derive_contact_mutation_keys`](../../src/contact_sync.odin#L112) | Derive the authentication and encryption keys for a mutation, or record which key ID the primary device must supply. |
| [`update_contact_collection_hash`](../../src/contact_sync.odin#L146) | Add or subtract the expanded value MAC from the contact collection hash. |
| [`apply_contact_action`](../../src/contact_sync.odin#L165) | Stage the saved-name change or deletion addressed by a contact mutation index. |
| [`remove_saved_contact_aliases`](../../src/contact_sync.odin#L259) | Remove saved records identifying either contact JID while retaining the selected primary entry. |
| [`apply_contact_record`](../../src/contact_sync.odin#L283) | Verify a record, decrypt its action and stage the resulting changes and integrity hashes. |
| [`download_contact_sync_blob`](../../src/contact_sync.odin#L367) | Read an external app-state blob reference and download its authenticated plaintext. |
| [`apply_authenticated_contact_batch`](../../src/contact_sync.odin#L390) | Apply a snapshot or incremental patch to a candidate store and verify its version and collection signatures. |
| [`apply_contact_collection`](../../src/contact_sync.odin#L512) | Decode the snapshot and patches in one server collection response. |
| [`rebase_contact_collection`](../../src/contact_sync.odin#L580) | Merge the authenticated address book and index MACs into the latest socket state after processing concurrent network events. |
| [`socket_sync_contacts`](../../src/contact_sync.odin#L623) | Fetch and persist authenticated contact pages or request a missing key from the primary device. |
| [`socket_request_contact_key`](../../src/contact_sync.odin#L822) | Send the missing key ID to the primary device in a durably staged pairwise-encrypted peer message. |
| [`socket_note_contact_update`](../../src/contact_sync.odin#L868) | Mark the address book incomplete when a server notification announces a newer version. |
| [`store_historical_contact_profiles`](../../src/contact_sync.odin#L945) | Import profile names from a history notification or persist its external reference for the socket loop. |
| [`download_contact_history`](../../src/contact_sync.odin#L991) | Copy a history reference across socket reads and fetch its authenticated compressed content. |
| [`socket_import_pending_contact_history`](../../src/contact_sync.odin#L1007) | Download one persisted profile-history reference and atomically import it into the current store. |
| [`contact_history_media`](../../src/contact_sync.odin#L1048) | Read the media key, path, size and hashes from an external contact-history reference. |
| [`decompress_history_chunk`](../../src/contact_sync.odin#L1074) | Inflate a complete compressed history chunk into a caller-sized buffer. |
| [`import_compressed_contact_profiles`](../../src/contact_sync.odin#L1090) | Decompress a push-name history chunk and persist previously unknown profile names. |
| [`download_contact_media`](../../src/contact_sync.odin#L1145) | Download and authenticate a bounded contact sync or history payload with an optional declared length. |
| [`contact_value_mac`](../../src/contact_sync.odin#L1279) | Authenticate an encrypted contact mutation with its operation and app-state key identifier. |
| [`encode_contact_add_patch`](../../src/contact_sync.odin#L1297) | Encode and sign a saved contact update against the current address-book hash and version. |
| [`socket_add_contact`](../../src/contact_sync.odin#L1458) | Create a saved WhatsApp contact by phone-number JID and verify its name through the linked session. |

<a id="file-src-contacts-odin"></a>

## src/contacts.odin

| Function | Behavior |
|---|---|
| [`contact_sync_status`](../../src/contacts.odin#L17) | Read whether the linked account has completed its last contact sync. |
| [`decode_saved_contact`](../../src/contacts.odin#L23) | Split a saved name record into its full name, first name and alternate JID. |
| [`contact_by_jid`](../../src/contacts.odin#L48) | Look up a contact by bare JID or its saved alternate and return the saved and profile names separately. |
| [`search_contact_jids`](../../src/contacts.odin#L85) | Return ordered JIDs whose owner-saved names contain the case-insensitive query, together with sync status. |
| [`contact_name_valid`](../../src/contacts.odin#L157) | Validate the UTF-8, length and separator constraints of a stored or queried name. |

<a id="file-src-identity-odin"></a>

## src/identity.odin

| Function | Behavior |
|---|---|
| [`socket_identity_strict`](../../src/identity.odin#L29) | Report whether a changed key is refused: `strict_identity` or `require_pinned_identity` is set. |
| [`socket_identity_owner`](../../src/identity.odin#L33) | Return the live socket a staged copy reports identity changes on. |
| [`identity_change_make`](../../src/identity.odin#L37) | Build an identity change record with its JID. |
| [`socket_identity_change_stage`](../../src/identity.odin#L56) | Hold an accepted key's event until the commit that pins it. |
| [`socket_identity_changes_settle`](../../src/identity.odin#L87) | After a commit, publish the held events whose key the live store now pins. |
| [`socket_identity_change_publish`](../../src/identity.odin#L120) | Log a change and queue its event, keeping the 256 newest. |
| [`socket_identity_change_note`](../../src/identity.odin#L109) | Count and publish a change that needs no commit: a refusal or an applied notice. |
| [`identity_record_address`](../../src/identity.odin#L141) | Name the Signal address an identity, session or sender-key record belongs to. |
| [`identity_address_of_user`](../../src/identity.odin#L166) | Report whether an address is a number's bare address or one of its devices. |
| [`identity_membership_includes`](../../src/identity.odin#L192) | Report whether a group's stored recipient devices include a device or any device of a number. |
| [`identity_records_delete`](../../src/identity.odin#L226) | Delete the sessions, sender keys and optionally pins of one device or of every device of a number, and the stored membership of each group that includes it. |
| [`socket_identity_replace_stage`](../../src/identity.odin#L301) | Pin a new key for a device and drop its sessions and sender keys in the caller's transaction. |
| [`socket_identity_notification`](../../src/identity.odin#L321) | Handle the server's identity notice: clear the number's pins and sessions unless strict, reissue the privacy token and report the change. |

<a id="file-src-media-odin"></a>

## src/media.odin

For an incoming private voice note or audio attachment, decode the received
`Socket_Message.protobuf` with `media_message_decode` and check for `.Audio`.
The MIME type identifies the original format, and `voice_note` indicates a
push-to-talk recording. Check `file_length` against `DEFAULT_MAX_MEDIA_SIZE`
before allocating a destination. Pass the original message and buffer to
`socket_download_media` and write the returned bytes after success.

| Function | Behavior |
|---|---|
| [`media_keys_clear`](../../src/media.odin#L92) | Erase derived media keys. |
| [`media_metadata_clear`](../../src/media.odin#L98) | Erase media metadata including the file key. |
| [`media_key_generate`](../../src/media.odin#L104) | Generate a random key for one media file. |
| [`media_keys_derive`](../../src/media.odin#L114) | Derive the IV, encryption key and MAC key for the media type. |
| [`media_encrypt`](../../src/media.odin#L156) | Encrypt a complete file and produce its authenticated download metadata. |
| [`media_decrypt`](../../src/media.odin#L231) | Verify and decrypt a complete encrypted media file. |
| [`media_ciphertext_authenticate`](../../src/media.odin#L335) | Check the encrypted file digest and authentication tag. |
| [`media_cbc_decrypt_blocks`](../../src/media.odin#L357) | Decrypt the media payload one AES-CBC block at a time. |
| [`media_plaintext_validate`](../../src/media.odin#L381) | Check decrypted size and plaintext digest against the message metadata. |
| [`compute_media_authentication_tag`](../../src/media.odin#L414) | Compute the media authentication tag over the IV and ciphertext. |
| [`media_metadata_from_message`](../../src/media.odin#L484) | Extract and validate decryption metadata from a media message. |
| [`media_download_url`](../../src/media.odin#L515) | Select the canonical CDN URL or build it from a validated direct path. |
| [`media_message_encode`](../../src/media.odin#L566) | Serialize an image or document message in its protobuf envelope. |
| [`media_message_decode`](../../src/media.odin#L594) | Decode supported media fields from a WhatsApp message. |
| [`decode_audio_message`](../../src/media.odin#L670) | Decode audio attachments and voice notes, including their duration, MIME type, CDN path, encryption key, and hashes. |
| [`media_message_field_known`](../../src/media.odin#L745) | Recognize the fields supported for the selected media type. |
| [`media_message_integer_decode`](../../src/media.odin#L772) | Read numeric media properties such as file length and timestamp. |
| [`media_message_bytes_decode`](../../src/media.odin#L802) | Assign a bytes or nested-context field to the decoded media. |
| [`media_message_string_decode`](../../src/media.odin#L847) | Validate and read text properties for the selected media type. |
| [`reaction_message_encode`](../../src/media.odin#L881) | Encode a reaction and its target message key. |
| [`reaction_message_decode`](../../src/media.odin#L905) | Decode a reaction and its target message key. |
| [`reaction_message_field_decode`](../../src/media.odin#L949) | Decode one reaction field and check its type. |
| [`reaction_checkmark_encode`](../../src/media.odin#L992) | Build the predefined checkmark reaction to a target message. |
| [`media_error_from_protobuf_writer`](../../src/media.odin#L1017) | Translate protobuf writer errors into media errors. |
| [`media_emit_envelope`](../../src/media.odin#L1046) | Write the outer WhatsApp message field containing the media body. |
| [`media_emit_body`](../../src/media.odin#L1070) | Write the fields of an image or document message. |
| [`media_emit_kind_validate`](../../src/media.odin#L1197) | Check that the supplied properties are valid for the selected media type. |
| [`media_emit_bytes_fields`](../../src/media.odin#L1218) | Write binary media fields such as keys and file digests. |
| [`media_emit_integer_context_fields`](../../src/media.odin#L1250) | Write numeric media properties and any nested context. |
| [`media_emit_context`](../../src/media.odin#L1296) | Write mentions, quotes and other supported media context fields. |
| [`reaction_emit_envelope`](../../src/media.odin#L1326) | Write the outer message containing a reaction. |
| [`reaction_emit_body`](../../src/media.odin#L1343) | Write the reaction target, text and timestamp. |
| [`media_emit_message_key`](../../src/media.odin#L1376) | Serialize the remote JID, stanza ID and sender information for a message key. |
| [`media_extract_content`](../../src/media.odin#L1394) | Locate the requested content inside a supported message envelope. |
| [`media_extract_wrapper`](../../src/media.odin#L1453) | Descend through a wrapped message to locate supported content. |
| [`media_context_decode`](../../src/media.odin#L1498) | Decode the context attached to a media message. |
| [`decode_reaction_target_message_key`](../../src/media.odin#L1553) | Decode a protobuf message key identifying the target stanza. |
| [`media_validate_protobuf`](../../src/media.odin#L1608) | Check that a byte slice consists of readable protobuf fields. |
| [`media_http_native`](../../src/media.odin#L1638) | Execute a media HTTP request using the native network client. |
| [`media_connection_query_encode`](../../src/media.odin#L1669) | Encode an IQ requesting media connection credentials and hosts. |
| [`media_connection_decode`](../../src/media.odin#L1696) | Parse upload authorization, expiry and host limits from the media connection result. |
| [`media_connection_node_decode`](../../src/media.odin#L1747) | Validate the media connection IQ and select its media node. |
| [`media_connection_hosts_validate`](../../src/media.odin#L1799) | Validate and count candidate media upload hosts. |
| [`read_media_host_upload_limit`](../../src/media.odin#L1826) | Read a media host's maximum permitted content length. |
| [`media_upload_url`](../../src/media.odin#L1837) | Build the upload endpoint from the host, encrypted hash and authorization. |
| [`media_upload_auth_encode`](../../src/media.odin#L1908) | Percent-encode the upload authorization for the query string. |
| [`media_upload_response_decode`](../../src/media.odin#L1943) | Decode the upload result and validate its URL and direct path. |
| [`media_upload_json_depth_validate`](../../src/media.odin#L2004) | Bound JSON nesting before parsing a media upload response. |
| [`media_upload`](../../src/media.odin#L2051) | Try eligible upload hosts within the overall time budget. |
| [`media_upload_input_validate`](../../src/media.odin#L2152) | Check the upload inputs, metadata and encrypted payload digest. |
| [`media_upload_exchange`](../../src/media.odin#L2181) | Send an upload to one host and parse its response. |
| [`media_download`](../../src/media.odin#L2223) | Fetch the encrypted media, authenticate it and decrypt into the output. |
| [`fetch_media_ciphertext`](../../src/media.odin#L2268) | Fetch bounded media ciphertext from a validated CDN URL and check the HTTP status. |
| [`media_download_settings`](../../src/media.odin#L2318) | Validate download bounds and prepare HTTP settings. |
| [`media_request_id_valid`](../../src/media.odin#L2338) | Check a media IQ request ID's length and UTF-8 encoding. |
| [`media_hostname_valid`](../../src/media.odin#L2342) | Validate the labels of a media hostname. |
| [`media_retry_request_encode`](../../src/media.odin#L2403) | Generate a nonce and encode an encrypted media retry request. |
| [`media_retry_request_with_nonce`](../../src/media.odin#L2423) | Encrypt a retry request using the supplied nonce and derived key. |
| [`media_retry_receipt_encode`](../../src/media.odin#L2470) | Build the retry receipt stanza with its encrypted payload. |
| [`media_retry_request_validate`](../../src/media.odin#L2521) | Check the target message, owner JID and fields of a retry request. |
| [`media_retry_event_decode`](../../src/media.odin#L2541) | Decode a media retry notification or server error. |
| [`media_retry_event_route_validate`](../../src/media.odin#L2598) | Validate the notification's routing and its retry children. |
| [`media_retry_decrypt`](../../src/media.odin#L2657) | Authenticate and decrypt a media retry response. |
| [`derive_media_retry_key`](../../src/media.odin#L2727) | Derive the AES-GCM retry key from the file's media key. |
| [`media_retry_notification_decode`](../../src/media.odin#L2739) | Read the result, stanza ID and refreshed direct path from retry data. |
| [`socket_http_execute`](../../src/media.odin#L2849) | Execute an HTTP job while the socket continues processing events. |
| [`socket_media_upload_http`](../../src/media.odin#L2880) | Upload media with the socket's HTTP configuration and event handling. |
| [`socket_media_download_http`](../../src/media.odin#L2922) | Download media using the socket and the appropriate HTTP execution path. |
| [`socket_media_download_direct`](../../src/media.odin#L3017) | Run the direct media download for the supplied job. |
| [`socket_http_worker`](../../src/media.odin#L3027) | Dispatch an HTTP worker job and publish its completion. |
| [`socket_http_worker_execute`](../../src/media.odin#L3075) | Execute one worker request with cancellation checks. |
| [`socket_http_run`](../../src/media.odin#L3107) | Run the worker while pumping the socket and join it on exit. |
| [`socket_media_retry_enqueue`](../../src/media.odin#L3178) | Queue an owning copy of a retry notification for later correlation. |
| [`socket_http_event_process`](../../src/media.odin#L3217) | Preserve messages and retry notifications received during HTTP work. |
| [`socket_send_image`](../../src/media.odin#L3235) | Encrypt, upload and send a group image with its caption. |
| [`socket_send_document`](../../src/media.odin#L3248) | Encrypt, upload and send a group document with its filename. |
| [`socket_send_reaction`](../../src/media.odin#L3272) | Encode and send a group reaction to the target message. |
| [`socket_react`](../../src/media.odin#L3315) | React to a received message in its group or private chat, or remove the reaction with an empty emoji. A private reaction reaches every device of both people. |
| [`socket_reaction_read`](../../src/media.odin#L3396) | Read a reaction from a received message, skipping other messages, reactions to other messages and people other than the respondent. |
| [`socket_send_media`](../../src/media.odin#L3430) | Validate a media send, reuse stored intent if possible, then encrypt, upload and send. |
| [`socket_media_existing_send`](../../src/media.odin#L3509) | Check whether a prior send can satisfy this media request and message ID. |
| [`socket_media_send_validate`](../../src/media.odin#L3585) | Validate the destination and media properties before starting a send. |
| [`socket_media_upload`](../../src/media.odin#L3625) | Request upload credentials and upload the encrypted file. |
| [`socket_media_message_send`](../../src/media.odin#L3679) | Encode uploaded metadata and dispatch the group message. |
| [`socket_download_media`](../../src/media.odin#L3741) | Download media from a received message and recover an expired location when supported. |
| [`socket_media_retry_send`](../../src/media.odin#L3800) | Send an encrypted retry receipt for the requested media. |
| [`socket_media_download_recover`](../../src/media.odin#L3825) | Obtain a refreshed direct path and retry the authenticated download. |
| [`socket_media_owner_jid`](../../src/media.odin#L3913) | Resolve the account's owner JID for a media retry receipt. |
| [`socket_media_wait_retry`](../../src/media.odin#L3951) | Wait for the media retry notification matching the stanza ID. |
| [`socket_media_retry_event_read`](../../src/media.odin#L4019) | Poll for socket events within the retry deadline. |
| [`socket_media_notification_open`](../../src/media.odin#L4052) | Validate the retry notification and decrypt its response. |

<a id="file-src-pairing-odin"></a>

## src/pairing.odin

| Function | Behavior |
|---|---|
| [`default_client_payload_config`](../../src/pairing.odin#L156) | Construct the default device and browser profile for a WhatsApp client payload. |
| [`session_init`](../../src/pairing.odin#L165) | Initialize a session after validating its client, pairing settings and stored credentials. |
| [`session_start`](../../src/pairing.odin#L219) | Checkpoint credentials, build the client payload and start the authenticated handshake. |
| [`session_read`](../../src/pairing.odin#L248) | Read a client payload and dispatch its session event. |
| [`session_process`](../../src/pairing.odin#L280) | Decode an incoming stanza and advance the login or pairing session. |
| [`session_server_ping`](../../src/pairing.odin#L344) | Report whether a stanza is a ping from the server that needs an answer. |
| [`session_server_ping_answer`](../../src/pairing.odin#L354) | Answer the server's ping with a result under its ID. |
| [`session_node_observe`](../../src/pairing.odin#L376) | Notify the observer of an incoming node and its acknowledgement class. |
| [`session_stream_ack_class`](../../src/pairing.odin#L407) | Classify acknowledgements present in a stream node. |
| [`session_ack_class`](../../src/pairing.odin#L446) | Map a stanza's class attribute to a protocol acknowledgement class. |
| [`session_stream_error`](../../src/pairing.odin#L486) | Translate a stream error into a session event or terminal failure. |
| [`session_login_accept`](../../src/pairing.odin#L509) | Accept a successful login and clear temporary pairing material. |
| [`session_pair_device`](../../src/pairing.odin#L527) | Handle a pair-device request, send its reply and emit the first QR code. |
| [`session_reg_refresh`](../../src/pairing.odin#L575) | Recognise a companion_reg_refresh notification that retires the pairing adv secret. |
| [`session_reg_refresh_handle`](../../src/pairing.odin#L590) | While pairing, rotate and persist the adv secret, acknowledge the notification and show the current QR again. |
| [`session_pair_success`](../../src/pairing.odin#L650) | Verify pairing success, checkpoint the account and send its signature reply. |
| [`session_tick`](../../src/pairing.odin#L691) | Drive keepalives, pairing timeouts and QR rotation at the supplied time. |
| [`session_close`](../../src/pairing.odin#L743) | Release session resources, erase pairing material and close the client. |
| [`session_payload_encode`](../../src/pairing.odin#L764) | Build a registration or login payload for the current credentials. |
| [`session_checkpoint`](../../src/pairing.odin#L814) | Save authentication state to the configured checkpoint path. |
| [`session_can_receive`](../../src/pairing.odin#L826) | Check whether the current session phase permits reads. |
| [`session_state_error`](../../src/pairing.odin#L839) | Return the stored failure or an invalid-session-state error. |
| [`session_fail`](../../src/pairing.odin#L847) | Mark the session failed and release its transport and temporary data. |
| [`session_send_keepalive_ping`](../../src/pairing.odin#L858) | Encode and send a keepalive ping IQ. |
| [`pairing_node_child`](../../src/pairing.odin#L968) | Find a tagged child in the pairing stanza. |
| [`pairing_jid_decode`](../../src/pairing.odin#L982) | Parse a supported user JID into numeric user and device components. |
| [`pairing_qr_format_valid`](../../src/pairing.odin#L1050) | Check whether the QR format is supported. |
| [`pairing_qr_companion_type`](../../src/pairing.odin#L1056) | Map a browser or platform name to the companion type in a linked-device QR. |
| [`pairing_qr_encode`](../../src/pairing.odin#L1079) | Encode the pairing reference and public credential fields as QR text. |
| [`pairing_device_handle`](../../src/pairing.odin#L1143) | Validate a pair-device stanza, load its references and prepare an IQ reply. |
| [`pairing_refs_decode`](../../src/pairing.odin#L1209) | Extract and validate the QR references from a pair-device stanza. |
| [`pairing_qr_next`](../../src/pairing.odin#L1237) | Emit the next pairing reference as a QR and update its expiry. |
| [`pairing_qr_current`](../../src/pairing.odin#L1287) | Encode the QR shown last again from the current adv secret without spending a ref. |
| [`pairing_qr_clear`](../../src/pairing.odin#L1315) | Erase outstanding pairing references and QR state. |
| [`pairing_success_handle`](../../src/pairing.odin#L1323) | Authenticate a pairing-success stanza and construct its signed reply. |
| [`pairing_success_stanza_decode`](../../src/pairing.odin#L1390) | Validate the pairing-success envelope and select its identity and device nodes. |
| [`pairing_success_hmac_decode`](../../src/pairing.odin#L1422) | Decode the identity wrapper and authenticate its HMAC. |
| [`pairing_success_signed_identity_decode`](../../src/pairing.odin#L1460) | Decode the signed identity and its embedded device details. |
| [`pairing_success_metadata_decode`](../../src/pairing.odin#L1491) | Read the paired device's JID and optional business/platform metadata. |
| [`pairing_success_signatures_prepare`](../../src/pairing.odin#L1530) | Verify the account signature and sign the new device identity. |
| [`pairing_success_reply_encode`](../../src/pairing.odin#L1575) | Encode the pair-device-sign IQ result. |
| [`pairing_ref_valid`](../../src/pairing.odin#L1626) | Check pairing reference length and permitted characters. |
| [`paired_account_validate`](../../src/pairing.odin#L1642) | Validate the paired account, its stored identity and signatures. |
| [`paired_account_signature_domain`](../../src/pairing.odin#L1684) | Choose the signing domain for the account type. |
| [`paired_account_signatures_validate`](../../src/pairing.odin#L1709) | Verify the stored account and device signatures. |
| [`qr_encode`](../../src/pairing.odin#L1884) | Encode text as a QR matrix and select a mask. |
| [`qr_data_encode`](../../src/pairing.odin#L1957) | Write QR byte-mode payload bits, terminator and padding. |
| [`qr_module_is_dark`](../../src/pairing.odin#L1976) | Read a module at the requested QR coordinates. |
| [`qr_terminal_render`](../../src/pairing.odin#L1995) | Render a QR matrix as terminal cells with a quiet border. |
| [`qr_terminal_destroy`](../../src/pairing.odin#L2051) | Release the allocated terminal rendering. |
| [`qr_bits_write`](../../src/pairing.odin#L2055) | Write a fixed number of bits into the QR data stream. |
| [`qr_count_raw_data_modules`](../../src/pairing.odin#L2062) | Calculate the number of raw data modules for a QR version. |
| [`qr_data_codeword_count`](../../src/pairing.odin#L2076) | Calculate the available data codewords after error correction. |
| [`qr_gf256_multiply`](../../src/pairing.odin#L2080) | Multiply two QR error-correction field elements. |
| [`qr_interleave`](../../src/pairing.odin#L2091) | Generate error-correction codewords and interleave QR blocks. |
| [`qr_set_function`](../../src/pairing.odin#L2147) | Set a QR module and mark it reserved for a function pattern. |
| [`qr_draw_function_patterns`](../../src/pairing.odin#L2161) | Draw and reserve the fixed QR function patterns. |
| [`qr_write_format_bits`](../../src/pairing.odin#L2232) | Write the mask and error-correction format bits to the matrix. |
| [`qr_apply_data_mask`](../../src/pairing.odin#L2266) | Apply the selected mask to data modules. |
| [`qr_penalty`](../../src/pairing.odin#L2304) | Score a QR matrix for visual patterns penalized by the specification. |
| [`qr_history_add`](../../src/pairing.odin#L2375) | Shift a new run length into the QR pattern history. |
| [`qr_history_patterns`](../../src/pairing.odin#L2388) | Count finder-like sequences in the recent runs. |
| [`web_version_discover`](../../src/pairing.odin#L2445) | Fetch WhatsApp Web version metadata and select a usable revision. |
| [`web_version_revision`](../../src/pairing.odin#L2514) | Extract the client revision from the WhatsApp Web service worker. |
| [`match_client_revision_key_at`](../../src/pairing.odin#L2558) | Recognize a revision field at a position in plain or escaped text. |
| [`parse_client_revision_digits`](../../src/pairing.odin#L2589) | Parse an unsigned revision following the field. |
| [`revision_space`](../../src/pairing.odin#L2657) | Recognize whitespace around a revision value. |
| [`web_version_parse`](../../src/pairing.odin#L2661) | Parse a dotted WhatsApp Web version into numeric components. |
| [`version_fetch_http`](../../src/pairing.odin#L2707) | Fetch version metadata over HTTP with the client headers. |

<a id="file-src-buttons-odin"></a>

## src/buttons.odin

| Function | Behavior |
|---|---|
| [`buttons_message_validate`](../../src/buttons.odin#L59) | Reject a buttons message owa cannot send: an empty text, no buttons or more than 10, an empty, oversized or repeated ID, an ID with a character other than an ASCII letter, digit, `_`, `-`, `.` or `:`, or an empty or oversized label. |
| [`button_id_valid`](../../src/buttons.odin#L105) | Accept an ID of ASCII letters, digits, `_`, `-`, `.` and `:` within the size limit. |
| [`buttons_message_encode`](../../src/buttons.odin#L125) | Validate a buttons message and encode it as an interactiveMessage with quick_reply native flow buttons. |
| [`buttons_message_emit`](../../src/buttons.odin#L154) | Write the messageContextInfo device list marker and the interactive message envelope. |
| [`buttons_interactive_emit`](../../src/buttons.odin#L176) | Write the body text, one native flow button per entry and the quoted message. |
| [`buttons_button_size`](../../src/buttons.odin#L218) | Measure one native flow button: its name and its JSON parameters. |
| [`buttons_params_write`](../../src/buttons.odin#L230) | Write the JSON a quick_reply button carries, escaping quotes and backslashes in the label. |
| [`buttons_error_from_protobuf_writer`](../../src/buttons.odin#L252) | Convert a protobuf writer error into a buttons error. |
| [`button_reply_decode`](../../src/buttons.odin#L279) | Find a tapped button in a received payload and borrow its ID, label and the ID of the message it answers. |
| [`button_reply_find`](../../src/buttons.odin#L287) | Scan message fields and recognized wrappers for either button reply form. |
| [`button_reply_legacy_decode`](../../src/buttons.odin#L325) | Read a buttonsResponseMessage, the form WhatsApp's apps send for a quick_reply tap. |
| [`button_reply_interactive_decode`](../../src/buttons.odin#L361) | Read an interactiveResponseMessage, taking the ID from its JSON parameters and the label from its body. A response without a button ID is not a button reply. |
| [`button_reply_target`](../../src/buttons.odin#L418) | Return the ID of the message a reply's context names. |
| [`button_reply_check`](../../src/buttons.odin#L435) | Reject a buttonsResponseMessage without an ID, or a reply with text that is not UTF-8. |
| [`button_reply_json_id`](../../src/buttons.odin#L452) | Return the string under the top-level id key of a JSON object, and report an ID owa would not send as missing. |
| [`button_reply_json_space`](../../src/buttons.odin#L533) | Skip JSON whitespace. |
| [`button_reply_json_string`](../../src/buttons.odin#L551) | Read one JSON string and report whether it holds an escape. |
| [`message_quote_context`](../../src/buttons.odin#L581) | Build the context that makes a sent message a reply to a received one, naming the sender without its device and the chat it came from: the group, or the other person in a private chat. |
| [`socket_send_buttons`](../../src/buttons.odin#L624) | Send a text with buttons to a group or one user device, optionally as a reply to a received message. Returns the ID that replies name. |
| [`socket_button_reply_read`](../../src/buttons.odin#L685) | Read a tapped button from a received message. Skip other messages, replies to a message other than the target and people other than the respondent. |

<a id="file-src-poll-odin"></a>

## src/poll.odin

| Function | Behavior |
|---|---|
| [`poll_message_validate`](../../src/poll.odin#L74) | Reject a poll WhatsApp cannot show: an empty question, fewer than 2 or more than 12 options, an empty or repeated option, or more selectable options than offered. |
| [`poll_secret_generate`](../../src/poll.odin#L112) | Fill the 32-byte message secret that later decrypts the poll's votes. |
| [`poll_message_encode`](../../src/poll.odin#L123) | Validate a poll and encode it as a pollCreationMessage with its secret in messageContextInfo. |
| [`poll_message_emit`](../../src/poll.odin#L152) | Write the messageContextInfo secret and the poll creation envelope. |
| [`poll_creation_emit`](../../src/poll.odin#L174) | Write the question, each option, the selectable option count and the quoted message. |
| [`poll_context_emit`](../../src/poll.odin#L203) | Write the quoted message\'s ID, sender, content and chat, and refuse quoted content that does not parse. |
| [`poll_error_from_protobuf_writer`](../../src/poll.odin#L229) | Convert a protobuf writer error into a poll error. |
| [`message_poll_type`](../../src/poll.odin#L255) | Return the stanza polltype of a payload: creation, vote, or empty for any other message. |
| [`message_poll_type_inner`](../../src/poll.odin#L259) | Scan message fields and recognized wrappers for a poll creation or vote. |
| [`poll_wrapped_message`](../../src/poll.odin#L297) | Return the Message nested in a FutureProofMessage wrapper. |
| [`poll_vote_decode`](../../src/poll.odin#L316) | Find a pollUpdateMessage in a received payload and borrow its poll key, encrypted vote and IV. The sizes are checked when the vote is decrypted, so a malformed vote on another poll can be skipped by ID. |
| [`poll_update_extract`](../../src/poll.odin#L394) | Locate one pollUpdateMessage at the top level or inside wrappers. |
| [`poll_enc_value_decode`](../../src/poll.odin#L449) | Read the encrypted payload and IV of a vote. |
| [`poll_error_from_media`](../../src/poll.odin#L485) | Convert a message-key decode error into a poll error. |
| [`poll_option_hash`](../../src/poll.odin#L498) | Hash an option name with SHA-256, the form a vote names its choices in. |
| [`poll_vote_decrypt`](../../src/poll.odin#L506) | Derive the vote key from the poll secret, ID, creator and voter, authenticate the vote and map its hashes to option indices. |
| [`poll_vote_choices`](../../src/poll.odin#L577) | Map the PollVoteMessage option hashes to option indices and reject options the poll never offered. |
| [`socket_send_poll`](../../src/poll.odin#L629) | Generate a poll secret and send the poll to a group or one user device, optionally as a reply to a received message. Refuses a message ID that is still pending. Returns the ID and secret needed to read votes. |
| [`socket_poll_vote_read`](../../src/poll.odin#L718) | Read a vote on a poll this account sent. Skip other messages, other polls and voters other than the respondent, then decrypt with the account's phone-number and LID identities and the voter's recorded alias. |

<a id="file-src-protobuf-odin"></a>

## src/privacy_token.odin

| Function | Behavior |
|---|---|
| [`privacy_token_decode`](../../src/privacy_token.odin#L31) | Split a stored privacy-token record into its token time, this account’s last issuance time and the token. |
| [`privacy_token_encode`](../../src/privacy_token.odin#L44) | Write a privacy-token record into a buffer. |
| [`privacy_token_cutoff`](../../src/privacy_token.odin#L56) | Return the start of the oldest of the four seven-day buckets a token stays valid for. |
| [`privacy_token_chat_eligible`](../../src/privacy_token.odin#L61) | Accept a user or LID chat that is neither the PSA account nor a bot. |
| [`privacy_token_storage_jid`](../../src/privacy_token.odin#L83) | Name a contact’s token by its LID when the PN→LID mapping is known, otherwise by its bare JID. |
| [`privacy_token_for_send`](../../src/privacy_token.odin#L107) | Return the contact’s unexpired token from the store, or nil. |
| [`socket_privacy_token_notification`](../../src/privacy_token.odin#L129) | Store the trusted_contact tokens of a privacy_token notification, keeping the issuance time and any newer token. |
| [`socket_privacy_token_issue`](../../src/privacy_token.odin#L213) | Issue this account’s token to a contact once per seven-day bucket and record when. |
| [`socket_privacy_token_write`](../../src/privacy_token.odin#L251) | Send this account's token to a contact with a given issuance time. |
| [`socket_privacy_token_reissue`](../../src/privacy_token.odin#L285) | Send the token issued in the current window again after the contact registers again. |
| [`socket_privacy_token_after_send`](../../src/privacy_token.odin#L307) | Issue the token after a successful send and log, rather than return, a failure. |
| [`privacy_token_append`](../../src/privacy_token.odin#L315) | Add the contact’s unexpired token to a stanza as a tctoken child when there is room. |
| [`socket_own_user`](../../src/privacy_token.odin#L335) | Report whether a JID names this account under its phone number or LID. |

## src/protobuf.odin

| Function | Behavior |
|---|---|
| [`handshake_client_hello_encode`](../../src/protobuf.odin#L65) | Write ClientHello with its ephemeral public key. |
| [`handshake_client_finish_encode`](../../src/protobuf.odin#L85) | Write ClientFinish with its encrypted static key and payload. |
| [`handshake_message_decode`](../../src/protobuf.odin#L134) | Decode the enclosing WAProto handshake message. |
| [`cert_chain_decode`](../../src/protobuf.odin#L187) | Decode a certificate chain's leaf and intermediate certificates. |
| [`certificate_details_decode`](../../src/protobuf.odin#L227) | Decode the signed details of one certificate. |
| [`certificate_details_field_decode`](../../src/protobuf.odin#L253) | Assign a decoded field to the certificate details and reject duplicate fields. |
| [`protobuf_handshake_inner_decode`](../../src/protobuf.odin#L322) | Decode the fields of the selected handshake variant. |
| [`protobuf_handshake_field_decode`](../../src/protobuf.odin#L345) | Assign one wire field to the matching handshake message member. |
| [`protobuf_certificate_decode`](../../src/protobuf.odin#L405) | Decode a certificate's raw signed details and signature. |
| [`protobuf_field_read`](../../src/protobuf.odin#L447) | Read one protobuf field's tag, wire type and value. |
| [`protobuf_varint_read`](../../src/protobuf.odin#L504) | Read an unsigned varint and reject truncated or overflowing encodings. |
| [`protobuf_varint_size`](../../src/protobuf.odin#L525) | Count the bytes required for an unsigned varint. |
| [`protobuf_varint_write`](../../src/protobuf.odin#L529) | Write a varint and advance the cursor. |
| [`registration_payload_encode`](../../src/protobuf.odin#L574) | Encode the registration ClientPayload with device and public key material. |
| [`registration_version_md5`](../../src/protobuf.odin#L633) | Hash the dotted client version for the registration payload. |
| [`login_payload_encode`](../../src/protobuf.odin#L657) | Encode a login ClientPayload for an already paired device. |
| [`device_props_encode`](../../src/protobuf.odin#L705) | Serialize the companion's OS, version and platform properties. |
| [`protobuf_write_limit`](../../src/protobuf.odin#L764) | Calculate the effective output limit for the protobuf writer. |
| [`protobuf_write_varint`](../../src/protobuf.odin#L772) | Write an unsigned varint through the bounded writer. |
| [`protobuf_write_header`](../../src/protobuf.odin#L792) | Write a field number and wire type. |
| [`protobuf_write_uint`](../../src/protobuf.odin#L797) | Encode an unsigned integer field. |
| [`protobuf_write_bytes`](../../src/protobuf.odin#L802) | Encode a length-delimited byte field and reject aliased input. |
| [`protobuf_write_string`](../../src/protobuf.odin#L835) | Validate UTF-8 and encode a protobuf string field. |
| [`client_payload_error_from_writer`](../../src/protobuf.odin#L848) | Translate a protobuf writer failure into a client payload error. |
| [`write_common_client_payload_fields`](../../src/protobuf.odin#L862) | Write client metadata shared by registration and login. |
| [`payload_config_validate`](../../src/protobuf.odin#L934) | Validate the client profile, platform strings and country code. |
| [`browser_platform_code`](../../src/protobuf.odin#L965) | Map the configured browser name to a platform enum value. |
| [`payload_copy_result`](../../src/protobuf.odin#L1022) | Copy the staged payload to the destination after validating size and overlap. |
| [`pairing_identity_hmac_decode`](../../src/protobuf.odin#L1073) | Decode the device identity and HMAC wrapper from the pairing response. |
| [`pairing_signed_identity_decode`](../../src/protobuf.odin#L1132) | Decode the device identity details, keys and signatures. |
| [`pairing_device_details_decode`](../../src/protobuf.odin#L1180) | Decode the device and account properties inside a signed identity. |
| [`pairing_signed_identity_encode`](../../src/protobuf.odin#L1237) | Serialize the signed device identity for a pairing reply. |
| [`text_message_decode`](../../src/protobuf.odin#L1355) | Decode a WhatsApp message starting at the outermost wrapper. |
| [`message_decode_inner`](../../src/protobuf.odin#L1363) | Dispatch supported message fields and descend through nested wrappers. |
| [`message_extended_text_decode`](../../src/protobuf.odin#L1431) | Decode extended text and its optional context. |
| [`message_wrapper_decode`](../../src/protobuf.odin#L1484) | Unwrap and decode the message contained in a wrapper field. |
| [`message_sender_key_distribution_decode`](../../src/protobuf.odin#L1539) | Decode a sender-key distribution and its group ID. |
| [`message_context_decode`](../../src/protobuf.odin#L1593) | Decode message context including mentions and quoted messages. |
| [`text_message_encode`](../../src/protobuf.odin#L1659) | Serialize a text message with its optional context. |
| [`text_message_encode_validate`](../../src/protobuf.odin#L1695) | Validate the text message before serialization. |
| [`text_message_context_size`](../../src/protobuf.odin#L1724) | Calculate context size and validate the quoted message. |
| [`text_message_encoded_sizes`](../../src/protobuf.odin#L1762) | Calculate the nested and complete encoded sizes for a text message. |
| [`message_context_fields_write`](../../src/protobuf.odin#L1817) | Write mentions and quoted-message fields into the context. |
| [`text_message_fields_write`](../../src/protobuf.odin#L1835) | Write the plain or extended-text message and its context. |
| [`message_field_size`](../../src/protobuf.odin#L1878) | Calculate the size of a length-delimited field including its header. |
| [`message_field_header`](../../src/protobuf.odin#L1886) | Write the tag and length of a length-delimited field. |
| [`message_field_write`](../../src/protobuf.odin#L1891) | Write a length-delimited message field and its contents. |

<a id="file-src-receive-odin"></a>

## src/receive.odin

| Function | Behavior |
|---|---|
| [`socket_process_node`](../../src/receive.odin#L17) | Dispatch incoming stanzas to message, acknowledgement and retry handlers. |
| [`socket_message_receipts_send`](../../src/receive.odin#L75) | Send the delivery, history and stanza acknowledgements needed for an incoming message. |
| [`message_unavailable`](../../src/receive.odin#L115) | Report an unavailable placeholder: an unavailable child and no enc. |
| [`socket_message_node_process`](../../src/receive.odin#L124) | Process an incoming message node and send acknowledgements or a retry request. |
| [`socket_message_ack_process`](../../src/receive.odin#L195) | Apply a server acknowledgement to the durable outbound message record. |
| [`socket_process_message`](../../src/receive.odin#L241) | Validate the message route, decrypt it and commit its durable outcome. |
| [`message_sender_unsupported`](../../src/receive.odin#L399) | Report a well-formed sender on a server the library never processes, such as a newsletter, bot, broadcast list or interop user. |
| [`socket_message_route_decode`](../../src/receive.odin#L415) | Extract and validate the group, participant and stanza ID of an incoming message. |
| [`socket_message_processed_commit`](../../src/receive.odin#L443) | Persist a processed-message marker alongside staged state changes. |
| [`socket_message_cipher_decrypt`](../../src/receive.odin#L455) | Decrypt a group or pairwise ciphertext with the correct sender state. |
| [`socket_message_distribution_install`](../../src/receive.odin#L511) | Install a sender-key distribution carried in a decrypted message. |
| [`socket_message_child_decrypt`](../../src/receive.odin#L561) | Decrypt one encrypted child, remove padding and process key distributions. |
| [`message_encryption_nack_reason`](../../src/receive.odin#L636) | Choose a negative-acknowledgement reason for unsupported encryption. |
| [`socket_message_payload_decrypt`](../../src/receive.odin#L663) | Dispatch encrypted children and select the decrypted message payload. |
| [`socket_message_control_commit`](../../src/receive.odin#L773) | Recognize an internal control message and commit its processed marker. |
| [`socket_message_event_commit`](../../src/receive.odin#L904) | Stage the incoming message for durable delivery and return a socket event. |
| [`socket_pairwise_decrypt`](../../src/receive.odin#L972) | Decrypt pairwise data with current or archived sessions and stage resulting state. |
| [`socket_pairwise_state_load`](../../src/receive.odin#L1062) | Load the current session and stored identity pin for a sender. |
| [`socket_pairwise_prekey_archive_select`](../../src/receive.odin#L1090) | Select an archived session matching the incoming prekey message. |
| [`socket_pairwise_one_time_prekey_load`](../../src/receive.odin#L1141) | Load the one-time prekey needed by the incoming session. |
| [`socket_pairwise_prekey_open`](../../src/receive.odin#L1164) | Open a prekey envelope with the appropriate session and key material. |
| [`socket_pairwise_whisper_open`](../../src/receive.odin#L1243) | Try current or archived receiving sessions for a Whisper message. |
| [`socket_pairwise_decryption_stage`](../../src/receive.odin#L1304) | Stage identity, session and consumed-key changes following successful decryption. |
| [`socket_stage_group`](../../src/receive.odin#L1338) | Serialize and stage an updated group sender-key record. |
| [`socket_message_unpad`](../../src/receive.odin#L1367) | Check and strip the repeated padding bytes from a message. |
| [`socket_store_clone`](../../src/receive.odin#L1387) | Clone the socket's durable store for a transaction. |
| [`socket_store_commit`](../../src/receive.odin#L1468) | Persist and install a candidate store, then clean up consumed prekeys. |
| [`socket_inbox_id_valid`](../../src/receive.odin#L1490) | Check a stanza ID before using it in an inbox record name. |
| [`socket_receive_group_valid`](../../src/receive.odin#L1504) | Validate an inbound group address for the receive path. |
| [`socket_inbox_key`](../../src/receive.odin#L1524) | Compute an inbox record key using the socket's current address mappings. |
| [`socket_inbox_key_store`](../../src/receive.odin#L1538) | Build the inbox key from the group, canonical sender and stanza ID. |
| [`socket_sender_is_self`](../../src/receive.odin#L1558) | Check whether the address identifies this account using the socket's state. |
| [`socket_sender_is_self_store`](../../src/receive.odin#L1566) | Resolve a sender against the supplied store and account identities. |
| [`socket_message_new`](../../src/receive.odin#L1625) | Construct a received message with owned copies of its data. |
| [`socket_inbox_stage`](../../src/receive.odin#L1691) | Serialize a received message into a candidate inbox record. |
| [`socket_message_complete`](../../src/receive.odin#L1746) | Commit completion of delivery by marking it processed and deleting its inbox entry. |
| [`socket_inbox_restore`](../../src/receive.odin#L2183) | Rebuild the pending message queue from durable inbox entries. |
| [`socket_inbox_record_restore`](../../src/receive.odin#L2196) | Decode and validate a stored inbox entry as a received message. |
| [`socket_cleanup_consumed_prekeys`](../../src/receive.odin#L2267) | Remove prekeys marked consumed by committed decryption and save the prekey store. |
| [`socket_retry_counter_read`](../../src/receive.odin#L2313) | Decode the retry attempt count and timestamp from a stored record. |
| [`socket_retry_counter_set`](../../src/receive.odin#L2340) | Store the retry count with the current timestamp. |
| [`socket_retry_prekeys_exhausted`](../../src/receive.odin#L2360) | Persist the terminal retry count when a new prekey cannot be issued. |
| [`socket_retry_keys_prepare`](../../src/receive.odin#L2408) | Generate and persist the keys required for a retry receipt. |
| [`socket_retry_body_prepare`](../../src/receive.odin#L2461) | Build the retry count, registration and optional key child nodes. |
| [`socket_retry_receipt_send`](../../src/receive.odin#L2499) | Write the encoded retry receipt to the socket. |
| [`socket_request_retry`](../../src/receive.odin#L2538) | Validate an incoming message's retry eligibility, persist the attempt and send the receipt. |
| [`socket_archive_session`](../../src/receive.odin#L2592) | Archive a pairwise session under its identity and prune displaced archives. |
| [`socket_send_delivery_receipt`](../../src/receive.odin#L2633) | Build and send a delivery receipt for the incoming stanza. |
| [`encode_current_unix_timestamp`](../../src/receive.odin#L2702) | Encode the current time as a processed-message timestamp. |
| [`processed_history_receipt`](../../src/receive.odin#L2710) | Check whether a durable processed marker requests a history-sync receipt on redelivery. |
| [`socket_processed_set`](../../src/receive.odin#L2714) | Store a timestamped marker for a processed message. |
| [`unwrap_protocol_message`](../../src/receive.odin#L2732) | Find the protocol payload in a decrypted message through supported wrappers. |
| [`message_contains_history_sync_notification`](../../src/receive.odin#L2800) | Detect a history sync notification inside supported message wrappers. |
| [`socket_protocol_has_history`](../../src/receive.odin#L2804) | Check a protocol message for a history sync field. |
| [`socket_send_history_receipt`](../../src/receive.odin#L2809) | Send the history-sync receipt to the appropriate account address. |
| [`socket_defer_retry`](../../src/receive.odin#L2857) | Queue an owned copy of an incoming retry request for deferred processing. |
| [`socket_acknowledge`](../../src/receive.odin#L2901) | Send the stanza acknowledgement with the original routing attributes. |
| [`socket_retry_outgoing`](../../src/receive.odin#L2968) | Answer a retry request for a stored message by renewing the requesting device's session and sending the message to that device again under the same ID: with a fresh sender key in a group, or as a DeviceSentMessage to this account's own devices in a private chat. |
| [`socket_retry_session_archive`](../../src/receive.odin#L3106) | Resolve and archive the current session before retrying delivery. |
| [`socket_replay_outbox`](../../src/receive.odin#L3167) | Resend the wire bytes for durable pending outbound messages. |
| [`socket_trust_identity`](../../src/receive.odin#L3192) | Commit an explicitly trusted identity for the device. |
| [`socket_prune_pending_ids`](../../src/receive.odin#L3229) | Collect pending message IDs that must survive pruning. |
| [`socket_retry_record_id`](../../src/receive.odin#L3272) | Extract a message ID from a retry record name. |
| [`socket_prune_retry_record`](../../src/receive.odin#L3292) | Check retry metadata for expiry and migrate its timestamp when needed. |
| [`socket_prune_record`](../../src/receive.odin#L3330) | Determine whether a stored record is eligible for expiry. |
| [`socket_prune_state`](../../src/receive.odin#L3540) | Prune eligible expired records in a single store transaction. |
| [`socket_message_alias_stage`](../../src/receive.odin#L3668) | Stage phone/LID aliases learned from an incoming message. |

<a id="file-src-send-odin"></a>

## src/send.odin

| Function | Behavior |
|---|---|
| [`socket_group_summaries_destroy`](../../src/send.odin#L16) | Free the strings and array owned by group summaries. |
| [`socket_groups_participating`](../../src/send.odin#L32) | Query the groups the account participates in and return owned summaries. |
| [`socket_groups_decode`](../../src/send.odin#L70) | Decode group IDs and subjects from the participating-groups response. |
| [`socket_groups_children_decode`](../../src/send.odin#L146) | Validate the response ID and expose the group list's child nodes. |
| [`socket_group_destroy`](../../src/send.odin#L181) | Release metadata and document storage owned by a socket group. |
| [`socket_group_metadata`](../../src/send.odin#L192) | Query group metadata and persist the participant address mappings. |
| [`socket_group_metadata_decode`](../../src/send.odin#L242) | Decode the response into a socket-owned group result. |
| [`socket_send_text`](../../src/send.odin#L275) | Encode text and send it as an encrypted group message. |
| [`socket_send_private_text`](../../src/send.odin#L328) | Encode a private text and send it to a person's devices, or to one device for a JID with a device suffix. |
| [`socket_send_private`](../../src/send.odin#L382) | Send an encoded message to a private chat: every device of the person and this account's other devices for a user JID, or one device for a JID with a device suffix. The stanza gets the type, poll meta or native flow biz child its payload needs. |
| [`socket_private_send_validate`](../../src/send.odin#L402) | Check a private send's JID, payload, message ID and socket state. |
| [`jid_has_device`](../../src/send.odin#L433) | Report whether a user JID names a device. |
| [`socket_send_private_device`](../../src/send.odin#L441) | Encrypt and send a message to one device, keeping its content for resends unless a resend is sending it. A retry resend carries its attempt count, `device_fanout="false"` and the receipt’s recipient. |
| [`device_sent_message_encode`](../../src/send.odin#L692) | Wrap a payload as the DeviceSentMessage this account's other devices receive, with its messageContextInfo beside it. |
| [`socket_send_private_devices`](../../src/send.odin#L743) | Look up the person's devices and this account's other devices, encrypt the message for each, and commit the sessions, stanza and content before writing. |
| [`socket_send_group`](../../src/send.odin#L1012) | Resolve group recipients and send or replay an encrypted outbound message. |
| [`socket_group_device_select`](../../src/send.odin#L1091) | Resolve device addresses and select recipients for the group send. |
| [`socket_group_sender_prepare`](../../src/send.odin#L1146) | Load or create the sending chain for this group and recipient set. |
| [`socket_group_distribution_pad`](../../src/send.odin#L1181) | Encode and pad a sender-key distribution message. |
| [`socket_group_participants_destroy`](../../src/send.odin#L1227) | Free the transient per-device participant data. |
| [`socket_group_distribution_encrypt`](../../src/send.odin#L1240) | Encrypt a sender-key distribution for one device and stage its session. |
| [`socket_group_participants_prepare`](../../src/send.odin#L1277) | Build participant nodes containing per-device encrypted distributions. Reactions ask each device to hide a decryption failure. |
| [`socket_group_sender_stage`](../../src/send.odin#L1348) | Stage the updated sender-key record in the candidate store. |
| [`socket_group_stanza_wire`](../../src/send.odin#L1384) | Assemble and encode the outbound encrypted group stanza, naming the caller’s media type on the skmsg. |
| [`socket_group_stanza_encode`](../../src/send.odin#L1459) | Prepare any required device identity and encode the group stanza. |
| [`group_recipient_token`](../../src/send.odin#L1506) | Write a user without their device as a compact name for the saved recipient list. |
| [`group_recipients_encode`](../../src/send.odin#L1535) | Build the owned list of people a group message is encrypted for. |
| [`group_recipient_listed`](../../src/send.odin#L1565) | Report whether a JID, under its phone number or recorded LID, is on a saved recipient list. |
| [`group_recipients_stored`](../../src/send.odin#L1592) | Return an owned copy of the recipient list saved with a message. |
| [`socket_group_content_stage`](../../src/send.odin#L1621) | Stage the original message content, destination and group recipients for future retry. |
| [`socket_group_existing_send`](../../src/send.odin#L1662) | Recognize an existing message ID and replay a pending send when appropriate. |
| [`socket_group_existing_intent`](../../src/send.odin#L1694) | Check that stored content and destination match the requested message ID. |
| [`socket_group_pending_replay`](../../src/send.odin#L1745) | Write the saved wire bytes for a pending outbound message. |
| [`socket_group_outbound_commit`](../../src/send.odin#L1815) | Durably commit the outbound intent, wire bytes and encryption state. |
| [`socket_group_dispatch`](../../src/send.odin#L1841) | Choose a message ID, encode and commit the stanza, then send it. |
| [`socket_group_payload_send`](../../src/send.odin#L1909) | Pad and encrypt the group payload and stage the updated sender chain. |
| [`socket_group_send_prepared`](../../src/send.odin#L1953) | Prepare sender keys and participant distributions before dispatch. |
| [`socket_group_members_without`](../../src/send.odin#L2083) | Join a group's device list without the devices strict mode refused. |
| [`socket_stage_session`](../../src/send.odin#L2103) | Serialize and stage a pairwise Signal session in the candidate store. |
| [`socket_outgoing_session`](../../src/send.odin#L2143) | Load an outbound session. Sends establish missing ones with `socket_sessions_prefetch` first, so this never queries the network. |
| [`socket_sessions_prefetch`](../../src/send.odin#L2180) | Before a send copies the store, query keys for devices with no session and commit each session in its own short transaction. Lists devices refused under strict mode. |
| [`socket_session_establish`](../../src/send.odin#L2233) | Check a fetched bundle against the pin and commit a new session for it, with no network wait between the copy and the commit. |
| [`socket_devices_without`](../../src/send.odin#L2309) | Remove refused devices from a device list, keeping its order. |
| [`socket_outgoing_identity_validate`](../../src/send.odin#L2322) | Check the recipient identity against the stored identity pin. |
| [`socket_outgoing_identity_change`](../../src/send.odin#L2341) | Trust a fetched bundle's new key, or under strict mode report the change and refuse the device. |
| [`socket_outgoing_session_cached`](../../src/send.odin#L2376) | Decode a cached session and check its remote identity. |
| [`socket_outgoing_keys_query`](../../src/send.odin#L2396) | Query the encryption key bundle for a destination device. |
| [`socket_group_devices`](../../src/send.odin#L2425) | Collect the group's users and query their eligible devices. |
| [`socket_group_users_collect`](../../src/send.odin#L2491) | Build the distinct user addresses needed for group device discovery. |
| [`socket_group_devices_append`](../../src/send.odin#L2543) | Append eligible device JIDs while excluding the sending device. |
| [`socket_group_devices_batch`](../../src/send.odin#L2584) | Query one batch of users and append the devices in the response. |
| [`pad_outbound_message`](../../src/send.odin#L2636) | Append a randomly chosen length of repeated padding bytes to a message. |
| [`generate_outbound_message_id`](../../src/send.odin#L2649) | Generate a WhatsApp outbound message ID using random bytes. |
| [`socket_same_device`](../../src/send.odin#L2655) | Compare the user, device and addressing domain of two device JIDs. |
| [`socket_send_primary_device_message`](../../src/send.odin#L2670) | Encrypt a control message for the primary device and durably stage its ciphertext before writing. |
| [`message_stanza_extras`](../../src/send.odin#L2863) | Work out the poll meta, the native flow biz child, whether the payload is a reaction, and the stanza type it needs. |
| [`message_reaction`](../../src/send.odin#L2913) | Report a reaction or encrypted reaction message at the top level or inside wrappers. |
| [`message_media`](../../src/send.odin#L2877) | Report a message kind both upstreams send with type media, at the top level or inside its wrappers. |
| [`message_native_flow`](../../src/send.odin#L2949) | Find an interactive message with native flow buttons at the top level or inside wrappers. |
| [`stanza_extras_type`](../../src/send.odin#L2996) | Choose the stanza type: reaction, poll, media for the kinds both upstreams treat as media, or text. |
| [`stanza_extras_append`](../../src/send.odin#L3014) | Append the poll meta and the native flow biz child a payload needs to a stanza. |

<a id="file-src-signal-odin"></a>

## src/signal.odin

| Function | Behavior |
|---|---|
| [`signal_group_record_clear`](../../src/signal.odin#L84) | Erase a group's sender-key record. |
| [`signal_group_init_sender`](../../src/signal.odin#L93) | Initialize a sending chain and signing identity for a group sender. |
| [`signal_group_distribution_encode`](../../src/signal.odin#L126) | Encode the current sender-key distribution for recipients. |
| [`signal_group_distribution_decode`](../../src/signal.odin#L174) | Decode and validate a sender-key distribution. |
| [`signal_group_distribution_process`](../../src/signal.odin#L258) | Install the received sender key while checking conflicting state. |
| [`signal_group_message_decode`](../../src/signal.odin#L310) | Decode a signed group message and its encrypted payload. |
| [`signal_group_message_encode`](../../src/signal.odin#L383) | Build and sign the group message for a supplied ciphertext. |
| [`signal_group_encrypt`](../../src/signal.odin#L432) | Derive message keys, encrypt and sign the group payload and advance sender state. |
| [`group_message_sign`](../../src/signal.odin#L515) | Write the group header and append the sender signature. |
| [`signal_group_decrypt`](../../src/signal.odin#L534) | Verify the sender signature, derive keys and decrypt the group message. |
| [`group_message_seed`](../../src/signal.odin#L599) | Retrieve or derive the seed for a given sender-chain iteration. |
| [`group_state_append`](../../src/signal.odin#L664) | Append a sender state to the bounded group history. |
| [`group_signing_public_key_valid`](../../src/signal.odin#L677) | Check whether a group signing public key is acceptable. |
| [`group_record_validate`](../../src/signal.odin#L685) | Validate all states and key pairs in a group sender record. |
| [`group_record_overlaps_buffer`](../../src/signal.odin#L729) | Check whether a buffer overlaps the group record's memory. |
| [`group_uint_write`](../../src/signal.odin#L733) | Write an unsigned protobuf field for a group message. |
| [`group_message_header_size`](../../src/signal.odin#L738) | Calculate the header size for a signed group message. |
| [`write_group_message_header`](../../src/signal.odin#L750) | Write the sender ID, chain iteration and ciphertext length. |
| [`signal_group_record_encode`](../../src/signal.odin#L764) | Serialize the group sender-key record with its checksum. |
| [`signal_group_record_decode`](../../src/signal.odin#L822) | Decode and validate a serialized group sender-key record. |
| [`group_snapshot_states_decode`](../../src/signal.odin#L889) | Read individual sender states from the group snapshot. |
| [`group_bytes_write`](../../src/signal.odin#L931) | Write a length-delimited protobuf field for group data. |
| [`signal_chain_keys`](../../src/signal.odin#L974) | Derive the next chain key and current message seed. |
| [`signal_message_keys`](../../src/signal.odin#L984) | Derive the pairwise cipher key, MAC key and IV from a message seed. |
| [`signal_ratchet_keys`](../../src/signal.odin#L1003) | Derive the next root and chain keys from a ratchet agreement. |
| [`signal_group_message_keys`](../../src/signal.odin#L1020) | Derive cipher material for a group message from its seed. |
| [`signal_cbc_encrypt`](../../src/signal.odin#L1039) | Encrypt a padded pairwise payload with AES-CBC. |
| [`signal_cbc_decrypt`](../../src/signal.odin#L1097) | Decrypt AES-CBC after checking the input, padding and output capacity. |
| [`signal_cbc_blocks_decrypt`](../../src/signal.odin#L1158) | Decrypt ciphertext blocks using the previous block or supplied IV. |
| [`signal_cbc_padding_size`](../../src/signal.odin#L1181) | Validate the final padding block and return the padding length. |
| [`signal_message_mac`](../../src/signal.odin#L1201) | Authenticate a pairwise message together with the sender and receiver identities. |
| [`signal_message_mac_verify`](../../src/signal.odin#L1235) | Check the supplied message MAC using constant-time comparison. |
| [`signal_session_clear`](../../src/signal.odin#L1368) | Erase an entire pairwise Signal session. |
| [`signal_session_init_initiator`](../../src/signal.odin#L1377) | Establish an initiating session from a validated remote prekey bundle. |
| [`signal_initiator_bundle_validate`](../../src/signal.odin#L1451) | Check the remote bundle and its signed prekey signature. |
| [`signal_initiator_root_derive`](../../src/signal.odin#L1471) | Compute the initiator's shared secrets and derive the initial root. |
| [`signal_identity_equal`](../../src/signal.odin#L1509) | Compare identity public keys in constant time. |
| [`signal_private_valid`](../../src/signal.odin#L1515) | Check the required clamp bits on a Signal private scalar. |
| [`signal_private_generate`](../../src/signal.odin#L1519) | Generate a clamped private scalar. |
| [`signal_public_valid`](../../src/signal.odin#L1525) | Check that a Signal public key has a valid field encoding and is nonzero. |
| [`signal_agreement`](../../src/signal.odin#L1533) | Perform X25519 agreement and reject invalid or zero shared secrets. |
| [`signal_x3dh_root`](../../src/signal.odin#L1550) | Derive the initial Signal root from the concatenated handshake secrets. |
| [`signal_whisper_decode`](../../src/signal.odin#L1571) | Decode a pairwise Whisper message and validate its ratchet public key. |
| [`signal_whisper_decode_field`](../../src/signal.odin#L1628) | Read one Whisper message field and enforce its wire constraints. |
| [`signal_prekey_message_decode`](../../src/signal.odin#L1670) | Decode the prekey envelope around the first pairwise message. |
| [`signal_prekey_message_decode_field`](../../src/signal.odin#L1728) | Read one prekey envelope field and check its expected representation. |
| [`signal_session_encrypt`](../../src/signal.odin#L1778) | Encrypt a pairwise payload and advance the sending chain. |
| [`signal_session_encrypt_sizes`](../../src/signal.odin#L1847) | Calculate the packet type and buffer sizes for pairwise encryption. |
| [`signal_session_whisper_encrypt`](../../src/signal.odin#L1888) | Encode, encrypt and authenticate the inner Whisper message. |
| [`signal_session_prekey_wrap`](../../src/signal.odin#L1928) | Wrap an initial Whisper message with the sender's prekey metadata. |
| [`signal_session_decrypt`](../../src/signal.odin#L1954) | Decrypt a pairwise message and commit the resulting session state on success. |
| [`signal_session_decrypt_prekey`](../../src/signal.odin#L1991) | Open a prekey message using the existing session or a new recipient session. |
| [`signal_prekey_existing_session_validate`](../../src/signal.odin#L2056) | Check that an existing session matches the incoming prekey envelope. |
| [`signal_session_init_recipient`](../../src/signal.odin#L2080) | Derive and initialize the recipient side of a prekey session. |
| [`signal_recipient_keys_validate`](../../src/signal.odin#L2138) | Validate the recipient's identity and prekey private material. |
| [`signal_session_decrypt_next`](../../src/signal.odin#L2162) | Select or ratchet the receiving chain, verify the MAC and decrypt. |
| [`signal_session_ratchet`](../../src/signal.odin#L2214) | Advance the Diffie–Hellman ratchet and establish fresh chains. |
| [`signal_session_message_seed`](../../src/signal.odin#L2278) | Look up or derive the seed for a received message counter. |
| [`signal_session_skip_through`](../../src/signal.odin#L2331) | Advance a receiving chain while saving skipped message keys. |
| [`signal_session_save_skipped`](../../src/signal.odin#L2363) | Store a skipped message key within the configured limit. |
| [`signal_receiving_chain_find`](../../src/signal.odin#L2390) | Find the receiving chain for a remote ratchet key. |
| [`signal_receiving_chain_slot`](../../src/signal.odin#L2400) | Choose or reclaim a slot for a receiving chain. |
| [`signal_session_ready`](../../src/signal.odin#L2429) | Check initialization and identity prerequisites for a session operation. |
| [`signal_session_overlaps_buffer`](../../src/signal.odin#L2446) | Check whether a data buffer overlaps the session structure. |
| [`signal_session_put_uint`](../../src/signal.odin#L2450) | Write an unsigned protobuf field for a pairwise session message. |
| [`signal_session_put_public`](../../src/signal.odin#L2456) | Write a typed public key into a session message. |
| [`signal_session_validate`](../../src/signal.odin#L2465) | Validate session keys, counters and receiving-chain state. |
| [`signal_session_chains_validate`](../../src/signal.odin#L2501) | Validate receiving chains and the associated skipped keys. |
| [`signal_session_encode`](../../src/signal.odin#L2572) | Serialize the pairwise session and append an integrity digest. |
| [`signal_session_keys_encode`](../../src/signal.odin#L2636) | Write the session's identities, ratchet keys and counters to its snapshot. |
| [`signal_session_chains_encode`](../../src/signal.odin#L2666) | Serialize receiving chains and skipped-message keys. |
| [`signal_session_decode`](../../src/signal.odin#L2699) | Decode and validate a snapshot before replacing the pairwise session. |
| [`signal_session_keys_decode`](../../src/signal.odin#L2753) | Read the key and counter fields of a session snapshot. |
| [`signal_session_snapshot_validate`](../../src/signal.odin#L2781) | Check the session snapshot's header, bounds and checksum. |
| [`signal_session_chains_decode`](../../src/signal.odin#L2807) | Read receiving chains and skipped keys from the snapshot. |

<a id="file-src-socket-odin"></a>

## src/socket.odin

Application loops can call `socket_read` or its alias `socket_receive`. Both return queued messages before reading the network.

| Function | Behavior |
|---|---|
| [`socket_identity_change_jid`](../../src/socket.odin#L155) | Return the device or number JID an identity change names. |
| [`socket_message_destroy`](../../src/socket.odin#L175) | Release all allocations owned by a received socket message. |
| [`socket_connect`](../../src/socket.odin#L252) | Validate settings, open the WebSocket and start the WhatsApp session. |
| [`socket_client_init`](../../src/socket.odin#L307) | Initialize the Noise client on the socket's existing transport. |
| [`socket_websocket_dial`](../../src/socket.odin#L330) | Dial the configured WhatsApp WebSocket and retain it on the socket. |
| [`socket_connect_validate`](../../src/socket.odin#L340) | Validate credentials and stores before opening the connection. |
| [`socket_connect_settings`](../../src/socket.odin#L376) | Fill in socket defaults and validate the pairing configuration. |
| [`socket_close`](../../src/socket.odin#L419) | Close the session and release pending messages and transport resources. |
| [`socket_tick`](../../src/socket.odin#L475) | Advance timers, retry work and maintenance for an open socket. |
| [`socket_receive_wire`](../../src/socket.odin#L552) | Receive the next network event under a temporary read deadline while synchronous waiters retain queued messages. |
| [`socket_receive_inner`](../../src/socket.odin#L574) | Route incoming session events through provisioning or online processing. |
| [`socket_login_provision_start`](../../src/socket.odin#L642) | Start the post-login prekey check and record the socket's own LID. |
| [`socket_provision`](../../src/socket.odin#L680) | Dispatch the IQ reply for the current provisioning stage. |
| [`socket_prekey_upload_start`](../../src/socket.odin#L697) | Prepare the next prekey upload, retrying unconfirmed keys, save the store and write the upload IQ. |
| [`socket_provision_count`](../../src/socket.odin#L725) | Handle the reported prekey count and upload keys or request activation. |
| [`socket_provision_upload`](../../src/socket.odin#L757) | Record an accepted prekey upload and request activation. |
| [`socket_handle_activation_response`](../../src/socket.odin#L784) | Handle the activation reply, restore messages and move the socket online. |
| [`socket_request_activation`](../../src/socket.odin#L840) | Send the active-state IQ and wait for its provisioning reply. |
| [`socket_provision_write`](../../src/socket.odin#L867) | Send a provisioning request under its write deadline. |
| [`socket_next_iq_id`](../../src/socket.odin#L879) | Generate the next IQ ID from time and the socket sequence. |
| [`socket_write`](../../src/socket.odin#L894) | Write encrypted stanza bytes under a bounded write deadline. |
| [`socket_fail`](../../src/socket.odin#L918) | Close the socket and retain its terminal error. |
| [`socket_read`](../../src/socket.odin#L989) | Return a queued message first or receive the next socket event. |
| [`socket_offline_batch_request`](../../src/socket.odin#L1041) | Reset the batch count and ask the server for the next offline batch of 100 stanzas. |
| [`socket_offline_note`](../../src/socket.odin#L1063) | Count a stanza of the offline catch-up and ask for the next batch once a full batch has arrived. |
| [`socket_control_node`](../../src/socket.odin#L1082) | Handle control stanzas such as offline previews and key notifications. |
| [`socket_poll`](../../src/socket.odin#L1128) | Check for queued or network activity within a timeout. |
| [`socket_network_poll`](../../src/socket.odin#L1155) | Poll the transport file descriptor for readable network events. |
| [`query_observer_set`](../../src/socket.odin#L1194) | Install the process-wide IQ query observer. |
| [`query_observe`](../../src/socket.odin#L1198) | Report a query observation to the installed observer. |
| [`socket_query`](../../src/socket.odin#L1208) | Send an IQ and wait for the reply with the matching ID. |
| [`socket_query_send`](../../src/socket.odin#L1255) | Encode a query node and write it to the socket. |
| [`socket_query_message_enqueue`](../../src/socket.odin#L1282) | Retain an unrelated incoming message while waiting for a query result. |
| [`socket_query_response_copy`](../../src/socket.odin#L1296) | Make an owning copy of the response node. |
| [`socket_query_response_receive`](../../src/socket.odin#L1325) | Read events until the matching IQ arrives or the deadline expires. |
| [`socket_receive_while_waiting`](../../src/socket.odin#L1358) | Poll for one frame during a synchronous request and queue unrelated live messages. |

<a id="file-src-state-store-odin"></a>

## src/state_store.odin

If a save returns `.Directory_Flush_Failed`, the replacement file is visible and its directory still needs to be flushed. Restore filesystem access and call `state_store_load` on the same store and path. A successful reload reconciles the revision and enables writes. Reconnect with a fresh socket.

| Function | Behavior |
|---|---|
| [`state_store_init`](../../src/state_store.odin#L283) | Initialize a record store bound to its owner identity. |
| [`state_store_clear`](../../src/state_store.odin#L314) | Erase stored record bytes and free the record list. |
| [`state_store_get`](../../src/state_store.odin#L333) | Look up record data by kind and name. |
| [`state_store_find_record`](../../src/state_store.odin#L345) | Find a stored record by kind and name and return its store-owned key and data. |
| [`state_store_delete`](../../src/state_store.odin#L366) | Erase and remove a matching record from the store. |
| [`state_store_set`](../../src/state_store.odin#L407) | Insert or replace a validated record while enforcing store limits. |
| [`state_store_find_upsert_index`](../../src/state_store.odin#L220) | Find the replacement index and check projected store size for an upsert. |
| [`state_store_encode`](../../src/state_store.odin#L470) | Serialize all records with the owner, revision and checksum. |
| [`state_store_clone`](../../src/state_store.odin#L525) | Deep-copy the store into independently owned records. |
| [`state_store_append_owned`](../../src/state_store.odin#L380) | Append a record with owned copies of its name and data. |
| [`state_store_decode_header`](../../src/state_store.odin#L595) | Check snapshot identity and integrity and read its revision and record count. |
| [`state_store_decode_records`](../../src/state_store.odin#L647) | Decode and validate snapshot records into the candidate store. |
| [`state_store_decode`](../../src/state_store.odin#L712) | Decode a complete snapshot before replacing the destination store. |
| [`state_store_save`](../../src/state_store.odin#L761) | Serialize the store and atomically replace the on-disk snapshot. |
| [`state_atomic_write`](../../src/state_store.odin#L890) | Translate durable file replacement failures into state-store errors. |
| [`state_store_load`](../../src/state_store.odin#L912) | Read a bounded snapshot from disk and restore the store. |
| [`state_record_valid`](../../src/state_store.odin#L986) | Check a record's kind, name and size constraints. |
| [`replace_file_durably`](../../src/state_store.odin#L1071) | Write a temporary file, flush it, rename it and sync its directory. |
| [`read_file_into_bounded_buffer`](../../src/state_store.odin#L1179) | Fill a bounded buffer from a file and detect oversized input. |
| [`sha256`](../../src/state_store.odin#L1199) | Return the 32-byte SHA-256 digest of the input. |
| [`state_store_export_v0_2`](../../src/state_store.odin#L1207) | Export a durable snapshot with the contact cursor, version hint and processed-message timestamps supported by owa v0.2.0 through v0.2.2. |
