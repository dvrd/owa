package whatsapp

import "core:bytes"
import "core:crypto"
import "core:encoding/endian"
import "core:fmt"
import "core:slice"
import "core:strings"
import "core:time"
import "core:unicode/utf8"

Socket_Group_Summary :: struct {
	jid, subject: string,
}

socket_group_summaries_destroy :: proc(groups: ^[dynamic]Socket_Group_Summary) {
	if groups == nil {
		return
	}

	for group in groups^ {
		delete(group.jid)
		delete(group.subject)
	}

	delete(groups^)
	groups^ = {}
}

// Sends the participating-groups IQ. The returned
// summaries own their strings and remain valid after the response is freed.
socket_groups_participating :: proc(
	socket: ^Socket,
) -> (
	[dynamic]Socket_Group_Summary,
	Socket_Error,
) {
	if socket == nil {
		return {}, {kind = .Invalid_Config}
	}

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	doc, query_error := socket_query(
		socket,
		{
			tag = "iq",
			attrs = []Binary_Node_Attribute {
				{"type", "get"},
				{"xmlns", "w:g2"},
				{"to", "@g.us"},
				{"id", id},
			},
			content = []Binary_Node {
				{
					tag = "participating",
					content = []Binary_Node{{tag = "participants"}, {tag = "description"}},
				},
			},
		},
	)
	if query_error.kind != .None {
		return {}, query_error
	}
	defer binary_document_destroy(&doc)

	return socket_groups_decode(doc.root, id)
}

socket_groups_decode :: proc(
	root: Binary_Node,
	request_id: string,
) -> (
	[dynamic]Socket_Group_Summary,
	Socket_Error,
) {
	children, children_error := socket_groups_children_decode(root, request_id)
	if children_error.kind != .None {
		return {}, children_error
	}

	groups: [dynamic]Socket_Group_Summary
	groups.allocator = context.allocator
	seen := make(map[string]bool)
	defer delete(seen)

	success := false
	defer if !success {
		socket_group_summaries_destroy(&groups)
	}

	for child in children {
		if child.tag != "group" {
			continue
		}

		if len(groups) >= 10000 {
			return {}, {kind = .Protocol_Error}
		}

		group_id, present := node_attr(child, "id")
		subject, _ := node_attr(child, "subject")

		if !present || !utf8.valid_string(group_id) || !utf8.valid_string(subject) {
			return {}, {kind = .Protocol_Error}
		}

		suffix := "" if strings.contains(group_id, "@") else "@g.us"
		jid, allocation := strings.concatenate({group_id, suffix})
		if allocation != nil {
			return {}, {kind = .Allocation_Failed, allocation = allocation}
		}

		if !group_jid_valid(jid) {
			delete(jid)
			return {}, {kind = .Protocol_Error}
		}

		if jid in seen {
			delete(jid)
			return {}, {kind = .Protocol_Error}
		}

		subject_copy, subject_error := strings.clone(subject)
		if subject_error != nil {
			delete(jid)
			return {}, {kind = .Allocation_Failed, allocation = subject_error}
		}

		if _, err := append(&groups, {jid = jid, subject = subject_copy}); err != nil {
			delete(jid)
			delete(subject_copy)
			return {}, {kind = .Allocation_Failed, allocation = err}
		}

		if _, err := map_insert(&seen, jid, true); err != nil {
			return {}, {kind = .Allocation_Failed, allocation = err}
		}
	}

	success = true

	return groups, {}
}

socket_groups_children_decode :: proc(
	root: Binary_Node,
	request_id: string,
) -> (
	[]Binary_Node,
	Socket_Error,
) {
	id, _ := node_attr(root, "id")
	kind, _ := node_attr(root, "type")

	if root.tag != "iq" || id != request_id || kind != "result" {
		return nil, {kind = .Protocol_Error}
	}

	container, found := pairing_node_child(root, "groups")
	if !found {
		return nil, {kind = .Protocol_Error}
	}

	children, ok := container.content.([]Binary_Node)

	if !ok && container.content != nil {
		return nil, {kind = .Protocol_Error}
	}

	return children, {}
}

Socket_Group :: struct {
	metadata:     Group_Metadata,
	document:     Binary_Document,
	participants: []Group_Participant,
	jid:          string,
}

socket_group_destroy :: proc(group: ^Socket_Group) {
	if group == nil {
		return
	}

	binary_document_destroy(&group.document)
	delete(group.participants)
	delete(group.jid)
	group^ = {}
}

socket_group_metadata :: proc(socket: ^Socket, jid: string) -> (Socket_Group, Socket_Error) {
	result: Socket_Group

	if !group_jid_valid(jid) {
		return {}, {kind = .Invalid_Config}
	}

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	doc, query_err := socket_query(
		socket,
		{
			tag = "iq",
			attrs = []Binary_Node_Attribute {
				{"type", "get"},
				{"xmlns", "w:g2"},
				{"to", jid},
				{"id", id},
			},
			content = []Binary_Node {
				{tag = "query", attrs = []Binary_Node_Attribute{{"request", "interactive"}}},
			},
		},
	)
	if query_err.kind != .None {
		return {}, query_err
	}

	result.document = doc
	success := false
	defer if !success {
		socket_group_destroy(&result)
	}

	if metadata_error := socket_group_metadata_decode(&result, doc, jid, id);
	   metadata_error.kind != .None {
		return {}, metadata_error
	}

	metadata := result.metadata

	if e := socket_record_group_lid_mappings(socket, metadata); e.kind != .None {
		return {}, e
	}

	success = true

	return result, {}
}

socket_group_metadata_decode :: proc(
	result: ^Socket_Group,
	doc: Binary_Document,
	jid, id: string,
) -> Socket_Error {
	owned_jid, allocation := strings.clone(jid)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	result.jid = owned_jid
	_, measured := group_metadata_decode(doc.root, result.jid, id, nil)

	if measured.kind != .None && measured.kind != .Destination_Undersized {
		return {kind = .Protocol_Error}
	}

	result.participants, allocation = make([]Group_Participant, measured.required_participants)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}

	metadata, decoded := group_metadata_decode(doc.root, result.jid, id, result.participants)

	if decoded.kind != .None {
		return {kind = .Protocol_Error}
	}

	result.metadata = metadata

	return {}
}

socket_send_text :: proc(
	socket: ^Socket,
	group, text: string,
	quote: ^Socket_Message = nil,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	message := Text_Message {
		kind = .Conversation,
		text = text,
	}

	if quote != nil {
		if quote.group != group {
			return "", {kind = .Invalid_Config}
		}

		message.kind, message.has_context = .Extended_Text, true
		message.context_info = {
			stanza_id          = quote.id,
			participant        = quote.participant,
			remote_jid         = group,
			quoted_message     = quote.protobuf,
			has_stanza_id      = true,
			has_participant    = true,
			has_remote_jid     = true,
			has_quoted_message = true,
		}
	}

	buffer := make(
		[]u8,
		min(
			MAX_SIGNAL_PLAINTEXT_SIZE,
			len(text) + 1024 + (quote == nil ? 0 : len(quote.protobuf)),
		),
	)
	defer delete(buffer)

	n, err := text_message_encode(buffer, message)
	if err != .None {
		return "", {kind = .Message_Failed, message = err}
	}

	return socket_send_group(socket, group, buffer[:n], message_id = message_id)
}

// One device JID supplied by the caller. Group fanout discovers devices with
// its usync query; this send does not issue one. The stanza copies the private
// inbound attributes: id, type text, and an enc child. Outbound destination is
// to. category is omitted, so this is not a peer control message.
socket_send_private_text :: proc(
	socket: ^Socket,
	jid, text: string,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	if group_jid_valid(jid) || !device_user_jid_valid(jid, true) {
		return "", {kind = .Invalid_Config}
	}

	if text == "" ||
	   len(text) > MAX_SIGNAL_PLAINTEXT_SIZE ||
	   (message_id != "" && !socket_inbox_id_valid(message_id)) {
		return "", {kind = .Invalid_Config}
	}

	if socket == nil ||
	   socket.phase != .Online ||
	   socket.store == nil ||
	   !socket.store.initialized ||
	   socket.prekeys == nil {
		return "", {kind = .Invalid_State}
	}

	message := Text_Message {
		kind = .Conversation,
		text = text,
	}

	buffer, buffer_allocation := make([]u8, min(MAX_SIGNAL_PLAINTEXT_SIZE, len(text) + 1024))
	if buffer_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = buffer_allocation}
	}
	defer {
		crypto.zero_explicit(raw_data(buffer), len(buffer))
		delete(buffer)
	}

	n, err := text_message_encode(buffer, message)
	if err != .None {
		return "", {kind = .Message_Failed, message = err}
	}

	if n + 16 > MAX_SIGNAL_PLAINTEXT_SIZE {
		return "", {kind = .Invalid_State}
	}

	id: string
	if message_id != "" {
		cloned, allocation := strings.clone(message_id)
		if allocation != nil {
			return "", {kind = .Allocation_Failed, allocation = allocation}
		}

		id = cloned
	} else {
		id = generate_outbound_message_id()
	}

	success := false
	defer if !success {
		delete(id)
	}

	candidate: State_Store
	defer state_store_clear(&candidate)

	if clone_error := socket_store_clone(&candidate, socket.store); clone_error.kind != .None {
		return "", clone_error
	}

	staged := new(Socket)
	if staged == nil {
		return "", {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention

	session := new(Signal_Session)
	if session == nil {
		return "", {kind = .Allocation_Failed, allocation = .Out_Of_Memory}
	}
	defer {
		signal_session_clear(session)
		free(session)
	}

	if session_error := socket_outgoing_session(socket, jid, session, &candidate);
	   session_error.kind != .None {
		return "", session_error
	}

	padded := pad_outbound_message(buffer[:n])
	defer {
		crypto.zero_explicit(raw_data(padded), len(padded))
		delete(padded)
	}

	_, required, measured := signal_session_encrypt(
		session,
		nil,
		padded,
		session.remote_identity_public,
	)
	if measured.kind != .Destination_Undersized {
		return "", {kind = .Signal_Failed, signal = measured}
	}

	cipher, cipher_allocation := make([]u8, required)
	if cipher_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = cipher_allocation}
	}
	defer {
		crypto.zero_explicit(raw_data(cipher), len(cipher))
		delete(cipher)
	}

	kind, written, encrypt_error := signal_session_encrypt(
		session,
		cipher,
		padded,
		session.remote_identity_public,
	)
	if encrypt_error.kind != .None {
		return "", {kind = .Signal_Failed, signal = encrypt_error}
	}

	enc_type := "pkmsg" if kind == .Prekey else "msg"
	enc_attrs := [2]Binary_Node_Attribute {
		{"v", "2"},
		{"type", enc_type},
	}

	children := [2]Binary_Node {
		{
			tag = "enc",
			attrs = enc_attrs[:],
			content = cipher[:written],
		},
		{},
	}

	count := 1
	identity: [MAX_PAIRING_IDENTITY_SIZE]u8
	if kind == .Prekey {
		if socket.auth == nil {
			return "", {kind = .Invalid_State}
		}

		account := &socket.auth.account
		identity_size, identity_error := pairing_signed_identity_encode(
			identity[:],
			{
				details = account.details[:account.details_size],
				account_signature_key = account.account_signature_key[:],
				account_signature = account.account_signature[:],
				device_signature = account.device_signature[:],
			},
			true,
		)
		if identity_error != .None {
			return "", {kind = .Protocol_Error}
		}

		children[1] = {
			tag = "device-identity",
			content = identity[:identity_size],
		}

		count = 2
	}

	attrs := [3]Binary_Node_Attribute {
		{"id", id},
		{"type", "text"},
		{"to", jid},
	}

	node := Binary_Node {
		tag = "message",
		attrs = attrs[:],
		content = children[:count],
	}

	size, node_measured := binary_node_encode(nil, node)
	if node_measured.kind != .Destination_Undersized {
		return "", {kind = .Binary_Failed, binary = node_measured}
	}

	wire, wire_allocation := make([]u8, size)
	if wire_allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = wire_allocation}
	}
	defer delete(wire)

	_, encoded := binary_node_encode(wire, node)
	if encoded.kind != .None {
		return "", {kind = .Binary_Failed, binary = encoded}
	}

	if stage_error := socket_stage_session(staged, jid, session); stage_error.kind != .None {
		return "", stage_error
	}

	if stored := state_store_set(&candidate, .Outbound_Message, id, wire); stored.kind != .None {
		return "", {kind = .State_Failed, state = stored}
	}

	if commit_error := socket_store_commit(socket, &candidate); commit_error.kind != .None {
		return "", commit_error
	}

	success = true
	if write_error := socket_write(socket, wire); write_error.kind != .None {
		return id, write_error
	}

	return id, {}
}

// Returns an owned message ID. Caller releases it after retaining its value
// wherever application quote/confirmation tracking requires it.
socket_send_group :: proc(
	socket: ^Socket,
	group: string,
	protobuf: []u8,
	media_type: string = "",
	message_id: string = "",
	only_device: string = "",
) -> (
	string,
	Socket_Error,
) {
	if socket == nil || socket.phase != .Online || len(protobuf) + 16 > MAX_SIGNAL_PLAINTEXT_SIZE {
		return "", {kind = .Invalid_State}
	}

	if id, handled, error := socket_group_existing_send(
		socket,
		group,
		media_type,
		message_id,
		only_device,
		protobuf,
	); handled {
		return id, error
	}

	metadata, meta_err := socket_group_metadata(socket, group)
	if meta_err.kind != .None {
		return "", meta_err
	}
	defer socket_group_destroy(&metadata)

	devices, device_err := socket_group_devices(socket, metadata.metadata)
	if device_err.kind == .None && only_device != "" {
		devices, device_err = socket_group_device_select(socket, devices, only_device)
	}

	if device_err.kind != .None {
		return "", device_err
	}
	defer {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	mode := metadata.metadata.addressing_mode
	me := cast(string)socket.auth.account.jid[:socket.auth.account.jid_size]
	if mode == "lid" {
		lid, found := state_store_get(socket.store, .LID_Mapping, "self")
		if !found {
			return "", {kind = .Invalid_State}
		}

		// Resolve this borrowed value to an owned address before the next query.
		me = cast(string)lid
	}

	canonical_me, canonical_err := socket_signal_address(socket, me)
	if canonical_err.kind != .None {
		return "", canonical_err
	}
	defer delete(canonical_me)

	return socket_group_send_prepared(
		socket,
		group,
		mode,
		media_type,
		message_id,
		only_device,
		canonical_me,
		protobuf,
		devices,
	)
}

socket_group_device_select :: proc(
	socket: ^Socket,
	devices: []string,
	only_device: string,
) -> (
	[]string,
	Socket_Error,
) {
	defer {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	if !device_user_jid_valid(only_device, true) {
		return nil, {kind = .Invalid_Config}
	}

	requested, e := socket_signal_address(socket, only_device)
	if e.kind != .None {
		return nil, e
	}
	defer delete(requested)

	selected := -1
	for jid, index in devices {
		canonical, canonical_err := socket_signal_address(socket, jid)

		if canonical_err.kind != .None {
			return nil, canonical_err
		}

		if canonical == requested {
			selected = index
		}

		delete(canonical)
	}

	if selected < 0 {
		return nil, {kind = .Invalid_Config}
	}

	selected_devices, allocation := make([]string, 1)
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}

	selected_devices[0] = devices[selected]
	devices[selected] = ""
	return selected_devices, {}
}

socket_group_sender_prepare :: proc(
	socket: ^Socket,
	record: ^Signal_Group_Record,
	key_name, members, only_device: string,
) -> Socket_Error {
	if snapshot, found := state_store_get(socket.store, .Sender_Key, key_name); found {
		if e := signal_group_record_decode(record, snapshot); e != .None {
			return {kind = .Group_Failed, group = e}
		}
	}

	// Fresh metadata/device discovery is used for every send. A changed
	// recipient set rotates the sender key, excluding removed devices.
	old_members, have_members := state_store_get(socket.store, .Sender_Key_Membership, key_name)
	if record.count == 0 ||
	   only_device == "" && (!have_members || !bytes.equal(old_members, transmute([]u8)members)) {
		seed, signing: [32]u8
		id_bytes: [4]u8
		crypto.rand_bytes(seed[:])
		crypto.rand_bytes(signing[:])
		crypto.rand_bytes(id_bytes[:])
		defer crypto.zero_explicit(&seed, size_of(seed))

		defer crypto.zero_explicit(&signing, size_of(signing))

		id := endian.unchecked_get_u32be(id_bytes[:])

		if e := signal_group_init_sender(record, id, seed, signing); e != .None {
			return {kind = .Group_Failed, group = e}
		}
	}

	return {}
}

socket_group_distribution_pad :: proc(
	group: string,
	record: ^Signal_Group_Record,
) -> (
	[]u8,
	Socket_Error,
) {
	distribution: [256]u8
	distribution_size, dist_err := signal_group_distribution_encode(distribution[:], record)

	if dist_err != .None {
		return nil, {kind = .Group_Failed, group = dist_err}
	}

	distro_message: [512]u8
	distro_size, message_err := text_message_encode(
		distro_message[:],
		{
			has_sender_key_distribution = true,
			sender_key_distribution = {
				group_id = group,
				distribution = distribution[:distribution_size],
				has_group_id = true,
				has_distribution = true,
			},
		},
	)

	if message_err != .None {
		return nil, {kind = .Message_Failed, message = message_err}
	}

	padded_distribution := pad_outbound_message(distro_message[:distro_size])

	return padded_distribution, {}
}

Socket_Group_Participants :: struct {
	participant_nodes:    []Binary_Node,
	participant_children: [][1]Binary_Node,
	participant_attrs:    [][1]Binary_Node_Attribute,
	ciphertexts:          [][]u8,
	enc_attrs:            [][3]Binary_Node_Attribute,
	include_identity:     bool,
}

socket_group_participants_destroy :: proc(participants: ^Socket_Group_Participants) {
	for data in participants.ciphertexts {
		delete(data)
	}

	delete(participants.ciphertexts)
	delete(participants.participant_nodes)
	delete(participants.participant_children)
	delete(participants.participant_attrs)
	delete(participants.enc_attrs)
	participants^ = {}
}

socket_group_distribution_encrypt :: proc(
	socket, staged: ^Socket,
	jid: string,
	ciphertext, padded_distribution: []u8,
) -> (
	Signal_Message_Type,
	int,
	Socket_Error,
) {
	session := new(Signal_Session)
	defer {
		signal_session_clear(session)
		free(session)
	}

	// The key query stays on the live socket. Session and identity writes do not.
	if e := socket_outgoing_session(socket, jid, session, staged.store); e.kind != .None {
		return {}, 0, e
	}

	kind, size, e := signal_session_encrypt(
		session,
		ciphertext,
		padded_distribution,
		session.remote_identity_public,
	)
	if e.kind != .None {
		return {}, 0, {kind = .Signal_Failed, signal = e}
	}

	if saved := socket_stage_session(staged, jid, session); saved.kind != .None {
		return {}, 0, saved
	}

	return kind, size, {}
}

socket_group_participants_prepare :: proc(
	socket, staged: ^Socket,
	devices: []string,
	padded_distribution: []u8,
	media_type: string,
) -> (
	Socket_Group_Participants,
	Socket_Error,
) {
	result: Socket_Group_Participants
	result.participant_nodes = make([]Binary_Node, len(devices))
	result.participant_children = make([][1]Binary_Node, len(devices))
	result.participant_attrs = make([][1]Binary_Node_Attribute, len(devices))
	result.ciphertexts = make([][]u8, len(devices))
	result.enc_attrs = make([][3]Binary_Node_Attribute, len(devices))
	success := false
	defer if !success {
		socket_group_participants_destroy(&result)
	}

	for jid, i in devices {
		result.ciphertexts[i] = make([]u8, 2048)
		kind, size, encryption_error := socket_group_distribution_encrypt(
			socket,
			staged,
			jid,
			result.ciphertexts[i],
			padded_distribution,
		)
		if encryption_error.kind != .None {
			return {}, encryption_error
		}

		type := "msg"

		if kind == .Prekey {
			type = "pkmsg"
			result.include_identity = true
		}

		result.enc_attrs[i] = {{"v", "2"}, {"type", type}, {"mediatype", media_type}}

		attr_count := media_type == "" ? 2 : 3
		result.participant_children[i] = {
			{
				tag = "enc",
				attrs = result.enc_attrs[i][:attr_count],
				content = result.ciphertexts[i][:size],
			},
		}

		result.participant_attrs[i] = {{"jid", jid}}

		result.participant_nodes[i] = {
			tag     = "to",
			attrs   = result.participant_attrs[i][:],
			content = result.participant_children[i][:],
		}
	}

	success = true
	return result, {}
}

socket_group_sender_stage :: proc(
	staged: ^Socket,
	record: ^Signal_Group_Record,
	key_name, members, only_device: string,
) -> Socket_Error {
	group_snapshot := make([]u8, MAX_STATE_RECORD_SIZE)
	defer {
		crypto.zero_explicit(raw_data(group_snapshot), len(group_snapshot)); delete(group_snapshot)
	}

	group_size, stored := signal_group_record_encode(group_snapshot, record)
	if stored != .None {
		return {kind = .Group_Failed, group = stored}
	}

	if e := state_store_set(staged.store, .Sender_Key, key_name, group_snapshot[:group_size]);
	   e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	if only_device == "" {
		if e := state_store_set(
			staged.store,
			.Sender_Key_Membership,
			key_name,
			transmute([]u8)members,
		); e.kind != .None {
			return {kind = .State_Failed, state = e}
		}
	}

	return socket_peer_touch(staged, staged.store, PEER_ACTIVITY_SENDER_KEY, key_name)
}

socket_group_stanza_wire :: proc(
	group, mode, only_device, id: string,
	ciphertext, identity: []u8,
	participant_nodes: []Binary_Node,
	include_identity: bool,
) -> (
	[]u8,
	Socket_Error,
) {
	children := [?]Binary_Node {
		{
			tag = "enc",
			attrs = []Binary_Node_Attribute{{"v", "2"}, {"type", "skmsg"}},
			content = ciphertext,
		},
		{tag = "participants", content = participant_nodes[:]},
		{tag = "device-identity", content = identity},
	}

	child_count := include_identity ? 3 : 2
	effective_mode := mode
	if effective_mode == "" {
		effective_mode = "pn"
	}

	node := Binary_Node {
		tag     = "message",
		attrs   = []Binary_Node_Attribute {
			{"id", id},
			{"type", "text"},
			{"to", group},
			{"addressing_mode", effective_mode},
		},
		content = children[:child_count],
	}

	node_attrs := [5]Binary_Node_Attribute {
		{"id", id},
		{"type", "text"},
		{"to", group},
		{"addressing_mode", effective_mode},
		{"participant", only_device},
	}

	node.attrs = node_attrs[:only_device == "" ? 4 : 5]
	size, measured := binary_node_encode(nil, node)
	if measured.kind != .Destination_Undersized {
		return nil, {kind = .Binary_Failed, binary = measured}
	}

	wire := make([]u8, size)
	_, encoded := binary_node_encode(wire, node)
	if encoded.kind != .None {
		delete(wire)
		return nil, {kind = .Binary_Failed, binary = encoded}
	}

	return wire, {}
}

socket_group_stanza_encode :: proc(
	socket: ^Socket,
	group, mode, only_device, id: string,
	ciphertext: []u8,
	participants: ^Socket_Group_Participants,
) -> (
	[]u8,
	Socket_Error,
) {
	identity: [MAX_PAIRING_IDENTITY_SIZE]u8
	identity_size := 0
	if participants.include_identity {
		a := &socket.auth.account
		n, e := pairing_signed_identity_encode(
			identity[:],
			{
				details = a.details[:a.details_size],
				account_signature_key = a.account_signature_key[:],
				account_signature = a.account_signature[:],
				device_signature = a.device_signature[:],
			},
			true,
		)
		if e != .None {
			return nil, {kind = .Protocol_Error}
		}

		identity_size = n
	}

	return socket_group_stanza_wire(
		group,
		mode,
		only_device,
		id,
		ciphertext,
		identity[:identity_size],
		participants.participant_nodes,
		participants.include_identity,
	)
}

socket_group_content_stage :: proc(
	socket: ^Socket,
	group, media_type, id: string,
	protobuf: []u8,
) -> Socket_Error {
	// Ratchets and the exact ciphertext share one atomic transaction. Reconnect
	// can replay this stanza without ever regenerating a used message key.
	created := fmt.aprintf("%d", time.to_unix_seconds(time.now()))
	defer delete(created)

	saved_content := Binary_Node {
		tag     = "saved",
		attrs   = []Binary_Node_Attribute {
			{"to", group},
			{"mediatype", media_type},
			{"t", created},
		},
		content = protobuf,
	}

	content_size, _ := binary_node_encode(nil, saved_content)
	content_wire := make([]u8, content_size)
	defer delete(content_wire)

	if _, e := binary_node_encode(content_wire, saved_content); e.kind != .None {
		return {kind = .Binary_Failed, binary = e}
	}

	if e := state_store_set(socket.store, .Outbound_Content, id, content_wire); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return {}
}

// Receipt-triggered device retries must reencrypt for that device; an ordinary
// repeated pending send instead reuses its exact durable ciphertext.
socket_group_existing_send :: proc(
	socket: ^Socket,
	group, media_type, id, only_device: string,
	protobuf: []u8,
) -> (
	string,
	bool,
	Socket_Error,
) {
	if id == "" {
		return "", false, {}
	}

	if _, error := socket_group_existing_intent(socket, group, media_type, id, protobuf);
	   error.kind != .None {
		return "", true, error
	}

	if only_device == "" {
		if wire, pending := state_store_get(socket.store, .Outbound_Message, id); pending {
			owned, error := socket_group_pending_replay(socket, id, wire)
			return owned, true, error
		}
	}

	// No durable ACK marker exists; absence of wire must not fabricate success.
	// Equal retained content without pending wire keeps the existing resend path.
	return "", false, {}
}

// Explicit IDs name an immutable intent while its content is retained. Reusing
// one for a different destination or payload must not replace a pending packet.
socket_group_existing_intent :: proc(
	socket: ^Socket,
	group, media_type, id: string,
	protobuf: []u8,
) -> (
	bool,
	Socket_Error,
) {
	if !socket_inbox_id_valid(id) {
		return false, {kind = .Invalid_Config}
	}

	if socket.store == nil || !socket.store.initialized {
		return false, {kind = .Invalid_State}
	}

	content, exists := state_store_get(socket.store, .Outbound_Content, id)
	if !exists {
		if _, pending := state_store_get(socket.store, .Outbound_Message, id); pending {
			return false, {kind = .Invalid_State}
		}

		return false, {}
	}

	document, decoded := binary_node_decode(content)
	if decoded.kind != .None {
		return false, {kind = .Binary_Failed, binary = decoded}
	}
	defer binary_document_destroy(&document)

	stored_group, _ := node_attr(document.root, "to")
	stored_media, _ := node_attr(document.root, "mediatype")
	stored_protobuf, valid := document.root.content.([]u8)
	if document.root.tag != "saved" || !valid {
		return false, {kind = .Protocol_Error}
	}

	if group != stored_group || media_type != stored_media {
		return false, {kind = .Invalid_Config}
	}

	if !bytes.equal(protobuf, stored_protobuf) {
		return false, {kind = .Invalid_Config}
	}

	return true, {}
}

// Replay uses the committed packet, never a second Signal encryption. A retained
// content record without pending wire is not treated as an ACK receipt here.
socket_group_pending_replay :: proc(
	socket: ^Socket,
	message_id: string,
	pending: []u8,
) -> (
	string,
	Socket_Error,
) {
	id, id_error := strings.clone(message_id)

	if id_error != nil {
		return "", {kind = .Allocation_Failed, allocation = id_error}
	}

	wire, wire_error := make([]u8, len(pending))

	if wire_error != nil {
		delete(id)
		return "", {kind = .Allocation_Failed, allocation = wire_error}
	}
	defer {
		crypto.zero_explicit(raw_data(wire), len(wire))
		delete(wire)
	}

	copy(wire, pending)

	return id, socket_write(socket, wire)
}

socket_group_outbound_stage :: proc(
	socket: ^Socket,
	group, media_type, id: string,
	protobuf, wire: []u8,
) -> Socket_Error {
	if _, intent_error := socket_group_existing_intent(socket, group, media_type, id, protobuf);
	   intent_error.kind != .None {
		return intent_error
	}

	if content_error := socket_group_content_stage(socket, group, media_type, id, protobuf);
	   content_error.kind != .None {
		return content_error
	}

	if e := state_store_set(socket.store, .Outbound_Message, id, wire); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return {}
}

socket_group_outbound_commit :: proc(
	socket: ^Socket,
	group, media_type, id: string,
	protobuf, wire: []u8,
) -> Socket_Error {
	if e := socket_group_outbound_stage(socket, group, media_type, id, protobuf, wire);
	   e.kind != .None {
		return e
	}

	if e := state_store_save(socket.store, socket.config.state_path); e.kind != .None {
		return socket_fail(socket, {kind = .State_Failed, state = e})
	}

	return {}
}

socket_group_dispatch :: proc(
	socket, staged: ^Socket,
	group, mode, media_type, message_id, only_device: string,
	protobuf, ciphertext: []u8,
	participants: ^Socket_Group_Participants,
) -> (
	string,
	Socket_Error,
) {
	id := generate_outbound_message_id()
	if message_id != "" {
		delete(id)
		id = strings.clone(message_id)
	}

	success := false
	defer if !success {
		delete(id)
	}

	wire, wire_error := socket_group_stanza_encode(
		socket,
		group,
		mode,
		only_device,
		id,
		ciphertext,
		participants,
	)
	if wire_error.kind != .None {
		return "", wire_error
	}
	defer delete(wire)

	if stage_error := socket_group_outbound_stage(staged, group, media_type, id, protobuf, wire);
	   stage_error.kind != .None {
		return "", stage_error
	}

	if commit_error := socket_store_commit(socket, staged.store); commit_error.kind != .None {
		// Every failed group snapshot ends the connection. The candidate is discarded.
		if socket.phase != .Failed {
			return "", socket_fail(socket, commit_error)
		}

		return "", commit_error
	}

	success = true
	if e := socket_write(socket, wire); e.kind != .None {
		return id, e
	}

	return id, {}
}

socket_group_payload_send :: proc(
	socket, staged: ^Socket,
	group, mode, media_type, message_id, only_device, key_name, members: string,
	protobuf: []u8,
	record: ^Signal_Group_Record,
	participants: ^Socket_Group_Participants,
) -> (
	string,
	Socket_Error,
) {
	padded := pad_outbound_message(protobuf)
	defer {
		crypto.zero_explicit(raw_data(padded), len(padded))
		delete(padded)
	}

	ciphertext := make([]u8, len(padded) + 256)
	defer delete(ciphertext)

	cipher_size, group_err := signal_group_encrypt(ciphertext, record, padded)
	if group_err != .None {
		return "", {kind = .Group_Failed, group = group_err}
	}

	if stage_error := socket_group_sender_stage(staged, record, key_name, members, only_device);
	   stage_error.kind != .None {
		return "", stage_error
	}

	return socket_group_dispatch(
		socket,
		staged,
		group,
		mode,
		media_type,
		message_id,
		only_device,
		protobuf,
		ciphertext[:cipher_size],
		participants,
	)
}

socket_group_send_prepared :: proc(
	socket: ^Socket,
	group, mode, media_type, message_id, only_device, canonical_me: string,
	protobuf: []u8,
	devices: []string,
) -> (
	string,
	Socket_Error,
) {
	key_name := fmt.aprintf("%s|%s", group, canonical_me)
	defer delete(key_name)

	record := new(Signal_Group_Record)
	defer {
		signal_group_record_clear(record)
		free(record)
	}

	members := strings.join(devices[:], "\n")
	defer delete(members)

	// Sessions, the sender key, and the outbound stanza commit together.
	// A device failure before that commit leaves the live store unchanged.
	candidate: State_Store
	defer state_store_clear(&candidate)

	if err := socket_store_clone(&candidate, socket.store); err.kind != .None {
		return "", err
	}

	staged := new(Socket)
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention

	if sender_error := socket_group_sender_prepare(staged, record, key_name, members, only_device);
	   sender_error.kind != .None {
		return "", sender_error
	}

	padded_distribution, distribution_error := socket_group_distribution_pad(group, record)
	if distribution_error.kind != .None {
		return "", distribution_error
	}
	defer {
		crypto.zero_explicit(raw_data(padded_distribution), len(padded_distribution))
		delete(padded_distribution)
	}

	participants, participant_error := socket_group_participants_prepare(
		socket,
		staged,
		devices,
		padded_distribution,
		media_type,
	)
	if participant_error.kind != .None {
		return "", participant_error
	}
	defer socket_group_participants_destroy(&participants)

	return socket_group_payload_send(
		socket,
		staged,
		group,
		mode,
		media_type,
		message_id,
		only_device,
		key_name,
		members,
		protobuf,
		record,
		&participants,
	)
}

socket_stage_session :: proc(
	socket: ^Socket,
	jid: string,
	session: ^Signal_Session,
) -> Socket_Error {
	base, suffix := jid, ""

	if at := strings.index_byte(jid, '#'); at >= 0 {
		base = jid[:at]
		suffix = jid[at:]
	}

	canonical, e := socket_signal_address(socket, base)
	if e.kind != .None {
		return e
	}
	defer delete(canonical)

	address := fmt.aprintf("%s%s", canonical, suffix)
	defer delete(address)

	buffer := make([]u8, MAX_SIGNAL_SESSION_STORE_SIZE)
	defer {
		crypto.zero_explicit(raw_data(buffer), len(buffer))
		delete(buffer)
	}

	n, err := signal_session_encode(buffer, session)

	if err.kind != .None {
		return {kind = .Signal_Failed, signal = err}
	}

	if e := state_store_set(socket.store, .Session, address, buffer[:n]); e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return socket_peer_touch(socket, socket.store, PEER_ACTIVITY_SESSION, canonical)
}

socket_outgoing_session :: proc(
	socket: ^Socket,
	jid: string,
	session: ^Signal_Session,
	records: ^State_Store = nil,
) -> Socket_Error {
	if socket == nil {
		return {kind = .Invalid_State}
	}

	// records is the candidate during a group send. Queries stay on socket.
	store := records if records != nil else socket.store

	if store == nil || !store.initialized {
		return {kind = .Invalid_State}
	}

	address, address_err := socket_signal_address_store(store, jid)
	if address_err.kind != .None {
		return address_err
	}
	defer delete(address)

	if data, found := state_store_get(store, .Session, address); found {
		return socket_outgoing_session_cached(store, session, data, address)
	}

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	doc, query_err := socket_outgoing_keys_query(socket, jid, id)
	if query_err.kind != .None {
		return query_err
	}
	defer binary_document_destroy(&doc)

	requested := [1]string{jid}

	bundles: [1]Remote_Key_Bundle
	_, e := device_keys_response_decode(doc.root, requested[:], id, bundles[:])

	if e.kind != .None {
		return {kind = .Device_Failed, device = e}
	}

	bundle := bundles[0].bundle
	if identity_error := socket_outgoing_identity_validate(
		store,
		address,
		&bundle,
		socket.config.require_pinned_identity,
	); identity_error.kind != .None {
		return identity_error
	}

	if err := signal_session_init_initiator(
		session,
		socket.auth.credentials.identity_private,
		socket.auth.credentials.registration_id,
		bundle,
		bundle.identity_public,
	); err.kind != .None {
		return {kind = .Signal_Failed, signal = err}
	}

	if e := state_store_set(store, .Identity, address, bundle.identity_public[:]);
	   e.kind != .None {
		return {kind = .State_Failed, state = e}
	}

	return {}
}

socket_outgoing_identity_validate :: proc(
	store: ^State_Store,
	address: string,
	bundle: ^Signal_Prekey_Bundle,
	require_pinned_identity: bool,
) -> Socket_Error {
	if old, found := state_store_get(store, .Identity, address); found {
		if len(old) != 32 || crypto.compare_constant_time(old, bundle.identity_public[:]) != 1 {
			return {kind = .Identity_Changed}
		}
	} else if require_pinned_identity {
		return {kind = .Identity_Changed}
	}

	return {}
}

socket_outgoing_session_cached :: proc(
	store: ^State_Store,
	session: ^Signal_Session,
	data: []u8,
	address: string,
) -> Socket_Error {
	if e := signal_session_decode(session, data); e.kind != .None {
		return {kind = .Signal_Failed, signal = e}
	}

	identity, pinned := state_store_get(store, .Identity, address)
	if !pinned ||
	   len(identity) != 32 ||
	   crypto.compare_constant_time(identity, session.remote_identity_public[:]) != 1 {
		return {kind = .Identity_Changed}
	}

	return {}
}

socket_outgoing_keys_query :: proc(
	socket: ^Socket,
	jid, id: string,
) -> (
	Binary_Document,
	Socket_Error,
) {
	return socket_query(
		socket,
		{
			tag = "iq",
			attrs = []Binary_Node_Attribute {
				{"xmlns", "encrypt"},
				{"type", "get"},
				{"to", "@s.whatsapp.net"},
				{"id", id},
			},
			content = []Binary_Node {
				{
					tag = "key",
					content = []Binary_Node {
						{tag = "user", attrs = []Binary_Node_Attribute{{"jid", jid}}},
					},
				},
			},
		},
	)
}

socket_group_devices :: proc(
	socket: ^Socket,
	group: Group_Metadata,
) -> (
	result: []string,
	err: Socket_Error,
) {
	users := make([dynamic]string)
	defer {
		for user in users {
			delete(user)
		}

		delete(users)
	}

	if users_error := socket_group_users_collect(group, &users); users_error.kind != .None {
		return nil, users_error
	}

	devices := make([dynamic]string)
	success := false

	defer if !success {
		for jid in devices {
			delete(jid)
		}

		delete(devices)
	}

	me := cast(string)socket.auth.account.jid[:socket.auth.account.jid_size]
	lid_bytes, have_lid := state_store_get(socket.store, .LID_Mapping, "self")
	// Discovery IQs can replace the store while we are filtering its device lists.
	lid, allocation := strings.clone(cast(string)lid_bytes)
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}
	defer delete(lid)

	for start := 0; start < len(users); start += MAX_DEVICE_QUERY_USERS {
		batch := users[start:min(start + MAX_DEVICE_QUERY_USERS, len(users))]
		if batch_error := socket_group_devices_batch(socket, batch, &devices, me, lid, have_lid);
		   batch_error.kind != .None {
			return nil, batch_error
		}
	}

	result, allocation = slice.clone(devices[:])
	if allocation != nil {
		return nil, {kind = .Allocation_Failed, allocation = allocation}
	}

	delete(devices)
	success = true

	return result, {}
}

socket_group_users_collect :: proc(
	group: Group_Metadata,
	users: ^[dynamic]string,
) -> Socket_Error {
	for p in group.participants {
		jid := p.jid

		if group.addressing_mode == "lid" && !strings.has_suffix(jid, "@lid") {
			jid = p.lid
		}

		if group.addressing_mode != "lid" && !strings.has_suffix(jid, "@s.whatsapp.net") {
			jid = p.phone_number
		}

		user, _, parse_err := pairing_jid_decode(jid)

		if parse_err.kind != .None {
			return {kind = .Invalid_Config}
		}

		domain := jid[strings.index_byte(jid, '@') + 1:]
		if domain == "c.us" {
			domain = "s.whatsapp.net"
		}

		normalized, allocation := strings.concatenate({user, "@", domain})
		if allocation != nil {
			return {kind = .Allocation_Failed, allocation = allocation}
		}

		if !device_user_jid_valid(normalized, false) {
			delete(normalized)
			return {kind = .Invalid_Config}
		}

		if slice.contains(users^[:], normalized) {
			delete(normalized)
			continue
		}

		if _, err := append(users, normalized); err != nil {
			delete(normalized)
			return {kind = .Allocation_Failed, allocation = err}
		}
	}

	return {}
}

socket_group_devices_append :: proc(
	storage: []Remote_Device,
	devices: ^[dynamic]string,
	me, lid: string,
	have_lid: bool,
) -> Socket_Error {
	for device in storage {
		buffer: [128]u8
		jid, jid_err := remote_device_jid(buffer[:], device)

		if jid_err.kind != .None {
			return {kind = .Device_Failed, device = jid_err}
		}

		if socket_same_device(jid, me) || have_lid && socket_same_device(jid, lid) {
			continue
		}

		if slice.contains(devices^[:], jid) {
			continue
		}

		owned_jid, allocation := strings.clone(jid)
		if allocation != nil {
			return {kind = .Allocation_Failed, allocation = allocation}
		}

		if _, err := append(devices, owned_jid); err != nil {
			delete(owned_jid)
			return {kind = .Allocation_Failed, allocation = err}
		}
	}

	return {}
}

socket_group_devices_batch :: proc(
	socket: ^Socket,
	batch: []string,
	devices: ^[dynamic]string,
	me, lid: string,
	have_lid: bool,
) -> Socket_Error {
	query_buffer, allocation := make([]u8, 65536)
	if allocation != nil {
		return {kind = .Allocation_Failed, allocation = allocation}
	}
	defer delete(query_buffer)

	id_buffer: [128]u8
	id := socket_next_iq_id(socket, id_buffer[:])
	n, encoded := devices_query_encode(query_buffer, batch, id)
	if encoded.kind != .None {
		return {kind = .Device_Failed, device = encoded}
	}

	query, decoded := binary_node_decode(query_buffer[:n])
	if decoded.kind != .None {
		return {kind = .Binary_Failed, binary = decoded}
	}
	defer binary_document_destroy(&query)

	doc, query_err := socket_query(socket, query.root)
	if query_err.kind != .None {
		return query_err
	}
	defer binary_document_destroy(&doc)

	_, measured := devices_response_decode(doc.root, batch, id, nil)
	if measured.kind != .None && measured.kind != .Destination_Undersized {
		return {kind = .Device_Failed, device = measured}
	}

	storage, storage_error := make([]Remote_Device, measured.required)
	if storage_error != nil {
		return {kind = .Allocation_Failed, allocation = storage_error}
	}
	defer delete(storage)

	count, parsed := devices_response_decode(doc.root, batch, id, storage)
	if parsed.kind != .None {
		return {kind = .Device_Failed, device = parsed}
	}

	return socket_group_devices_append(storage[:count], devices, me, lid, have_lid)
}

pad_outbound_message :: proc(message: []u8) -> []u8 {
	byte: [1]u8
	crypto.rand_bytes(byte[:])
	n := cast(int)(byte[0] & 15) + 1
	result := make([]u8, len(message) + n)
	copy(result, message)
	for &c in result[len(message):] {
		c = cast(u8)n
	}

	return result
}

generate_outbound_message_id :: proc() -> string {
	random: [9]u8
	crypto.rand_bytes(random[:])
	return fmt.aprintf("3EB0%02X", string(random[:]))
}

socket_same_device :: proc(a, b: string) -> bool {
	au, ad, ae := pairing_jid_decode(a)
	bu, bd, be := pairing_jid_decode(b)

	if ae.kind != .None || be.kind != .None || au != bu || ad != bd {
		return false
	}

	a_lid := strings.has_suffix(a, "@lid")
	b_lid := strings.has_suffix(b, "@lid")

	return a_lid == b_lid
}

// Atomically persist the primary device ratchet and ciphertext before writing the peer stanza.
socket_send_primary_device_message :: proc(
	socket: ^Socket,
	id: string,
	message: []u8,
	history := false,
	placeholder_resend := false,
) -> Socket_Error {
	me := string(socket.auth.account.jid[:socket.auth.account.jid_size])
	user, _, e := pairing_jid_decode(me)
	if e.kind != .None {
		return {kind = .Invalid_State}
	}

	server := "@lid" if strings.has_suffix(me, "@lid") else "@s.whatsapp.net"
	jid := fmt.aprintf("%s%s", user, server)
	defer delete(jid)

	padded := pad_outbound_message(message)
	defer delete(padded)

	session := new(Signal_Session)
	defer {signal_session_clear(session); free(session)}

	encryption_jid := jid
	owned_lid: string
	defer delete(owned_lid)

	if own_lid, known := state_store_get(socket.store, .LID_Mapping, "self");
	   known && strings.has_suffix(jid, "@s.whatsapp.net") {
		lid_user, _, invalid := pairing_jid_decode(string(own_lid))
		if invalid.kind != .None || !strings.has_suffix(string(own_lid), "@lid") {
			return {kind = .Protocol_Error}
		}

		owned_lid = fmt.aprintf("%s@lid", lid_user)
		if err := socket_record_lid_mapping(socket, jid, owned_lid); err.kind != .None {
			return err
		}

		// Keep an owned value across the prekey IQ, which can replace the store.
		encryption_jid = owned_lid
	}

	if err := socket_outgoing_session(socket, encryption_jid, session); err.kind != .None {
		return err
	}

	cipher: [2048]u8
	kind, n, encrypt_err := signal_session_encrypt(
		session,
		cipher[:],
		padded,
		session.remote_identity_public,
	)
	if encrypt_err.kind != .None {
		return {kind = .Signal_Failed, signal = encrypt_err}
	}

	enc_type := "pkmsg" if kind == .Prekey else "msg"
	children := [3]Binary_Node {
		{tag = "meta", attrs = []Binary_Node_Attribute{{"appdata", "default"}}},
		{
			tag = "enc",
			attrs = []Binary_Node_Attribute{{"v", "2"}, {"type", enc_type}},
			content = cipher[:n],
		},
		{},
	}

	count := 2
	identity: [2048]u8
	if kind == .Prekey {
		acc := &socket.auth.account
		size, error := pairing_signed_identity_encode(
			identity[:],
			{
				details = acc.details[:acc.details_size],
				account_signature_key = acc.account_signature_key[:],
				account_signature = acc.account_signature[:],
				device_signature = acc.device_signature[:],
			},
			true,
		)
		if error != .None {
			return {kind = .Protocol_Error}
		}

		children[2] = {
			tag     = "device-identity",
			content = identity[:size],
		}

		count = 3
	}

	attrs := [6]Binary_Node_Attribute {
		{"id", id},
		{"type", "text"},
		{"category", "peer"},
		{"to", jid},
		{"push_priority", "high"},
		{"privacy_sensitive", "1"},
	}

	attr_count := 5
	if history || placeholder_resend {
		attrs[4].value = "high_force"
	}

	if history {
		attr_count = 6
	}

	node := Binary_Node {
		tag     = "message",
		attrs   = attrs[:attr_count],
		content = children[:count],
	}

	wire: [8192]u8
	size, error := binary_node_encode(wire[:], node)
	if error.kind != .None {
		return {kind = .Binary_Failed, binary = error}
	}

	candidate: State_Store
	defer state_store_clear(&candidate)

	if err := socket_store_clone(&candidate, socket.store); err.kind != .None {
		return err
	}

	staged := new(Socket)
	defer free(staged)

	staged.store = &candidate
	staged.config.peer_record_retention = socket.config.peer_record_retention
	if err := socket_stage_session(staged, encryption_jid, session); err.kind != .None {
		return err
	}

	if err := state_store_set(&candidate, .Outbound_Message, id, wire[:size]); err.kind != .None {
		return {kind = .State_Failed, state = err}
	}

	if err := socket_store_commit(socket, &candidate); err.kind != .None {
		return err
	}

	if err := socket_write(socket, wire[:size]); err.kind != .None {
		return err
	}

	return {}
}
