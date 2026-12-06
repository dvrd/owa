package whatsapp

import "core:unicode/utf8"

// A buttons message shows a text with tappable replies under it. Tapping one
// sends its ID back, so nobody has to type a number from a list.
MAX_BUTTONS :: 10
MAX_BUTTONS_TEXT_SIZE :: 4096
MAX_BUTTON_ID_SIZE :: 256
MAX_BUTTON_LABEL_SIZE :: 128

// Room for {"id":"…","display_text":"…"} with every label byte escaped.
MAX_BUTTON_PARAMS_SIZE :: MAX_BUTTON_ID_SIZE + 2 * MAX_BUTTON_LABEL_SIZE + 32

// Message field numbers from WAWebProtobufsE2E.Message.
BUTTONS_FIELD_CONTEXT_INFO :: 35
BUTTONS_FIELD_INTERACTIVE :: 45
BUTTONS_FIELD_REPLY :: 43
BUTTONS_FIELD_INTERACTIVE_REPLY :: 48

BUTTONS_QUICK_REPLY :: "quick_reply"

Buttons_Error_Kind :: enum {
	None,
	Invalid_Buttons,
	Not_A_Button_Reply,
	Invalid_Reply,
	Invalid_Protobuf,
	Invalid_UTF8,
	Message_Oversized,
	Destination_Undersized,
	Overlapping_Buffers,
}

Buttons_Error :: struct {
	kind:     Buttons_Error_Kind,
	protobuf: Protobuf_Error,
}

// The ID comes back in the reply and is never shown. It holds ASCII letters,
// digits, '_', '-', '.' and ':' only, so no client has to escape it when it
// answers in JSON.
Button :: struct {
	id, label: string,
}

Buttons_Message :: struct {
	text:         string,
	buttons:      []Button,
	context_info: Message_Context,
	has_context:  bool,
}

// target_id is the ID of the buttons message the person answered.
Button_Reply :: struct {
	id, label, target_id: string,
}

buttons_message_validate :: proc(message: Buttons_Message) -> Buttons_Error {
	if len(message.text) == 0 || len(message.text) > MAX_BUTTONS_TEXT_SIZE {
		return {kind = .Invalid_Buttons}
	}

	if !utf8.valid_string(message.text) {
		return {kind = .Invalid_UTF8}
	}

	if len(message.buttons) == 0 || len(message.buttons) > MAX_BUTTONS {
		return {kind = .Invalid_Buttons}
	}

	for button, index in message.buttons {
		if len(button.id) == 0 || len(button.id) > MAX_BUTTON_ID_SIZE {
			return {kind = .Invalid_Buttons}
		}

		if len(button.label) == 0 || len(button.label) > MAX_BUTTON_LABEL_SIZE {
			return {kind = .Invalid_Buttons}
		}

		if !utf8.valid_string(button.id) || !utf8.valid_string(button.label) {
			return {kind = .Invalid_UTF8}
		}

		if !button_id_valid(button.id) {
			return {kind = .Invalid_Buttons}
		}

		for i in 0 ..< len(button.label) {
			if button.label[i] < 0x20 {
				return {kind = .Invalid_Buttons}
			}
		}

		for earlier in message.buttons[:index] {
			if earlier.id == button.id {
				return {kind = .Invalid_Buttons}
			}
		}
	}

	return {}
}

button_id_valid :: proc(id: string) -> bool {
	if len(id) == 0 || len(id) > MAX_BUTTON_ID_SIZE {
		return false
	}

	for i in 0 ..< len(id) {
		switch id[i] {
		case 'a' ..= 'z', 'A' ..= 'Z', '0' ..= '9', '_', '-', '.', ':':
			continue
		}

		return false
	}

	return true
}

// Encodes a Message with an interactiveMessage whose native flow holds one
// quick_reply button per entry. A nil dst returns the size it needs with
// Destination_Undersized.
buttons_message_encode :: proc(dst: []u8, message: Buttons_Message) -> (int, Buttons_Error) {
	if e := buttons_message_validate(message); e.kind != .None {
		return 0, e
	}

	measure := Protobuf_Writer {
		target  = dst,
		measure = true,
	}

	buttons_message_emit(&measure, message)
	if measure.err != .None {
		return 0, buttons_error_from_protobuf_writer(&measure)
	}

	if len(dst) < measure.at {
		return measure.at, {kind = .Destination_Undersized}
	}

	writer := Protobuf_Writer {
		dst    = dst,
		target = dst,
	}

	buttons_message_emit(&writer, message)

	return writer.at, buttons_error_from_protobuf_writer(&writer)
}

buttons_message_emit :: proc(writer: ^Protobuf_Writer, message: Buttons_Message) {
	// messageContextInfo with an empty deviceListMetadata and version 2, as
	// the clients that show these buttons receive it.
	protobuf_write_header(writer, BUTTONS_FIELD_CONTEXT_INFO, 4)
	protobuf_write_header(writer, 1, 0)
	protobuf_write_uint(writer, 2, 2)

	measure := Protobuf_Writer {
		target  = writer.target,
		measure = true,
	}

	buttons_interactive_emit(&measure, message)
	if measure.err != .None {
		writer.err, writer.protobuf = measure.err, measure.protobuf
		return
	}

	protobuf_write_header(writer, BUTTONS_FIELD_INTERACTIVE, measure.at)
	buttons_interactive_emit(writer, message)
}

buttons_interactive_emit :: proc(writer: ^Protobuf_Writer, message: Buttons_Message) {
	// InteractiveMessage.body.text
	protobuf_write_header(writer, 2, message_field_size(1, len(message.text)))
	protobuf_write_string(writer, 1, message.text)

	flow_size := 0
	for button in message.buttons {
		flow_size += message_field_size(1, buttons_button_size(button))
	}

	// InteractiveMessage.nativeFlowMessage.buttons
	protobuf_write_header(writer, 6, flow_size)

	for button in message.buttons {
		storage: [MAX_BUTTON_PARAMS_SIZE]u8
		params := buttons_params_write(storage[:], button)

		protobuf_write_header(writer, 1, buttons_button_size(button))
		protobuf_write_string(writer, 1, BUTTONS_QUICK_REPLY)
		protobuf_write_string(writer, 2, params)
	}

	if !message.has_context {
		return
	}

	measure := Protobuf_Writer {
		target  = writer.target,
		measure = true,
	}

	poll_context_emit(&measure, message.context_info)
	if measure.err != .None {
		writer.err, writer.protobuf = measure.err, measure.protobuf
		return
	}

	protobuf_write_header(writer, 15, measure.at)
	poll_context_emit(writer, message.context_info)
}

// Size of one NativeFlowButton: its name and its buttonParamsJson.
buttons_button_size :: proc(button: Button) -> int {
	storage: [MAX_BUTTON_PARAMS_SIZE]u8
	params := buttons_params_write(storage[:], button)

	return(
		message_field_size(1, len(BUTTONS_QUICK_REPLY)) +
		message_field_size(2, len(params)) \
	)
}

// Writes the JSON a quick_reply button carries. The button must be valid and
// dst at least MAX_BUTTON_PARAMS_SIZE long.
buttons_params_write :: proc(dst: []u8, button: Button) -> string {
	n := copy(dst, `{"id":"`)
	n += copy(dst[n:], button.id)
	n += copy(dst[n:], `","display_text":"`)

	for i in 0 ..< len(button.label) {
		c := button.label[i]

		if c == '"' || c == '\\' {
			dst[n] = '\\'
			n += 1
		}

		dst[n] = c
		n += 1
	}

	n += copy(dst[n:], `"}`)

	return cast(string)dst[:n]
}

buttons_error_from_protobuf_writer :: proc(writer: ^Protobuf_Writer) -> Buttons_Error {
	switch writer.err {
	case .None:
		return {}

	case .Oversized:
		return {kind = .Message_Oversized}

	case .Overlapping_Buffers:
		return {kind = .Overlapping_Buffers}

	case .Invalid_UTF8:
		return {kind = .Invalid_UTF8}

	case .Invalid_Metadata:
		return {kind = .Invalid_Buttons}

	case .Invalid_Protobuf:
		return {kind = .Invalid_Protobuf, protobuf = writer.protobuf}
	}

	return {kind = .Invalid_Protobuf}
}

// Finds a tapped button in a received Message. Payloads that are not button
// replies return Not_A_Button_Reply, so callers can try this on every
// message. The result borrows src.
button_reply_decode :: proc(src: []u8) -> (Button_Reply, Buttons_Error) {
	if len(src) > MAX_PROTOBUF_MESSAGE_SIZE {
		return {}, {kind = .Message_Oversized}
	}

	return button_reply_find(src, 0)
}

button_reply_find :: proc(src: []u8, depth: int) -> (Button_Reply, Buttons_Error) {
	if depth > MAX_MESSAGE_NESTING {
		return {}, {kind = .Not_A_Button_Reply}
	}

	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return {}, {kind = .Invalid_Protobuf, protobuf = e}
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case BUTTONS_FIELD_REPLY:
			return button_reply_legacy_decode(field.data)

		case BUTTONS_FIELD_INTERACTIVE_REPLY:
			return button_reply_interactive_decode(field.data)

		case 37, 40, 53, 55, 59:
			inner, found := poll_wrapped_message(field.data)
			if !found {
				return {}, {kind = .Not_A_Button_Reply}
			}

			return button_reply_find(inner, depth + 1)
		}
	}

	return {}, {kind = .Not_A_Button_Reply}
}

// ButtonsResponseMessage: what WhatsApp's apps send for a quick_reply tap.
button_reply_legacy_decode :: proc(src: []u8) -> (reply: Button_Reply, err: Buttons_Error) {
	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return {}, {kind = .Invalid_Protobuf, protobuf = e}
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case 1:
			reply.id = cast(string)field.data

		case 2:
			reply.label = cast(string)field.data

		case 3:
			target, target_error := button_reply_target(field.data)
			if target_error.kind != .None {
				return {}, target_error
			}

			reply.target_id = target
		}
	}

	return button_reply_check(reply)
}

// InteractiveResponseMessage: the ID travels as JSON in
// nativeFlowResponseMessage.paramsJson and the label in body.text. A response
// without a button ID is some other interactive reply, not a tap.
button_reply_interactive_decode :: proc(src: []u8) -> (reply: Button_Reply, err: Buttons_Error) {
	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return {}, {kind = .Invalid_Protobuf, protobuf = e}
		}

		if field.wire_type != 2 {
			continue
		}

		switch field.number {
		case 1:
			if text, found := poll_wrapped_message(field.data); found {
				reply.label = cast(string)text
			}

		case 2:
			inner_at := 0

			for inner_at < len(field.data) {
				inner, inner_error := protobuf_field_read(field.data, &inner_at)
				if inner_error != .None {
					return {}, {kind = .Invalid_Protobuf, protobuf = inner_error}
				}

				if inner.number == 2 && inner.wire_type == 2 {
					// Flows and other native responses carry no button ID.
					id, found := button_reply_json_id(cast(string)inner.data)
					if !found {
						return {}, {kind = .Not_A_Button_Reply}
					}

					reply.id = id
				}
			}

		case 15:
			target, target_error := button_reply_target(field.data)
			if target_error.kind != .None {
				return {}, target_error
			}

			reply.target_id = target
		}
	}

	if reply.id == "" {
		return {}, {kind = .Not_A_Button_Reply}
	}

	return button_reply_check(reply)
}

// ContextInfo.stanzaId
button_reply_target :: proc(src: []u8) -> (string, Buttons_Error) {
	at := 0

	for at < len(src) {
		field, e := protobuf_field_read(src, &at)
		if e != .None {
			return "", {kind = .Invalid_Protobuf, protobuf = e}
		}

		if field.number == 1 && field.wire_type == 2 {
			return cast(string)field.data, {}
		}
	}

	return "", {}
}

button_reply_check :: proc(reply: Button_Reply) -> (Button_Reply, Buttons_Error) {
	if reply.id == "" {
		return {}, {kind = .Invalid_Reply}
	}

	if !utf8.valid_string(reply.id) ||
	   !utf8.valid_string(reply.label) ||
	   !utf8.valid_string(reply.target_id) {
		return {}, {kind = .Invalid_UTF8}
	}

	return reply, {}
}

// Returns the string under the top-level "id" key of a JSON object. Only an
// ID buttons_message_validate accepts is returned, so anything else is
// reported as missing. The result borrows text.
button_reply_json_id :: proc(text: string) -> (string, bool) {
	at := button_reply_json_space(text, 0)
	if at >= len(text) || text[at] != '{' {
		return "", false
	}

	at += 1

	for {
		at = button_reply_json_space(text, at)
		if at >= len(text) || text[at] != '"' {
			return "", false
		}

		key, key_end, _, key_ok := button_reply_json_string(text, at)
		if !key_ok {
			return "", false
		}

		at = button_reply_json_space(text, key_end)
		if at >= len(text) || text[at] != ':' {
			return "", false
		}

		at = button_reply_json_space(text, at + 1)
		if at >= len(text) {
			return "", false
		}

		if text[at] == '"' {
			value, value_end, escaped, value_ok := button_reply_json_string(text, at)
			if !value_ok {
				return "", false
			}

			if key == "id" {
				return value, !escaped && button_id_valid(value)
			}

			at = value_end
		} else {
			depth := 0

			for at < len(text) {
				c := text[at]

				if c == '"' {
					_, end, _, ok := button_reply_json_string(text, at)
					if !ok {
						return "", false
					}

					at = end
					continue
				}

				if c == '{' || c == '[' {
					depth += 1
				} else if c == '}' || c == ']' {
					if depth == 0 {
						break
					}

					depth -= 1
				} else if c == ',' && depth == 0 {
					break
				}

				at += 1
			}
		}

		at = button_reply_json_space(text, at)
		if at >= len(text) || text[at] != ',' {
			return "", false
		}

		at += 1
	}
}

button_reply_json_space :: proc(text: string, from: int) -> int {
	at := from

	for at < len(text) {
		switch text[at] {
		case ' ', '\t', '\n', '\r':
			at += 1
			continue
		}

		break
	}

	return at
}

// Reads the JSON string that starts at text[from]. end is the index after
// its closing quote, and escaped reports a backslash inside it.
button_reply_json_string :: proc(
	text: string,
	from: int,
) -> (
	value: string,
	end: int,
	escaped, ok: bool,
) {
	at := from + 1

	for at < len(text) {
		switch text[at] {
		case '"':
			return text[from + 1:at], at + 1, escaped, true

		case '\\':
			escaped = true
			at += 2

		case:
			at += 1
		}
	}

	return "", at, escaped, false
}

// Builds the context that makes a sent message a reply to a received one.
// participant_storage and chat_storage hold bare JIDs the result borrows, so
// they must outlive it.
message_quote_context :: proc(
	participant_storage, chat_storage: []u8,
	quote: ^Socket_Message,
) -> (
	Message_Context,
	bool,
) {
	sender, ok := jid_bare(participant_storage, quote.participant)
	if !ok || !stanza_id_valid(quote.id) {
		return {}, false
	}

	// The chat the quote came from, so a reply sent into another chat can
	// still point at it. A private chat is named by the other person.
	chat := quote.group
	if chat == "" {
		chat = sender
		if quote.from_me {
			peer, have := jid_bare(chat_storage, quote.recipient)
			if !have {
				return {}, false
			}

			chat = peer
		}
	}

	return {
			stanza_id = quote.id,
			participant = sender,
			quoted_message = quote.protobuf,
			remote_jid = chat,
			has_stanza_id = true,
			has_participant = true,
			has_quoted_message = len(quote.protobuf) > 0,
			has_remote_jid = true,
		},
		true
}

// Sends a text with buttons under it to a group JID or to one user device
// JID. With quote the message is a reply to that received message. Keep the
// returned ID to recognise the replies; it is owned by the caller.
socket_send_buttons :: proc(
	socket: ^Socket,
	chat, text: string,
	buttons: []Button,
	quote: ^Socket_Message = nil,
	message_id: string = "",
) -> (
	string,
	Socket_Error,
) {
	message := Buttons_Message {
		text    = text,
		buttons = buttons,
	}

	participant, quoted_chat: [MAX_BARE_JID_SIZE]u8
	if quote != nil {
		message.context_info, message.has_context = message_quote_context(
			participant[:],
			quoted_chat[:],
			quote,
		)
		if !message.has_context {
			return "", {kind = .Invalid_Config}
		}
	}

	required, measured := buttons_message_encode(nil, message)
	if measured.kind != .Destination_Undersized {
		kind: Socket_Error_Kind = .Buttons_Message_Failed
		if measured.kind == .Invalid_Buttons || measured.kind == .Invalid_UTF8 {
			kind = .Invalid_Config
		}

		return "", {kind = kind, buttons = measured}
	}

	buffer, allocation := make([]u8, required)
	if allocation != nil {
		return "", {kind = .Allocation_Failed, allocation = allocation}
	}
	defer delete(buffer)

	n, encode_error := buttons_message_encode(buffer, message)
	if encode_error.kind != .None {
		return "", {kind = .Buttons_Message_Failed, buttons = encode_error}
	}

	if group_jid_valid(chat) {
		return socket_send_group(socket, chat, buffer[:n], message_id = message_id)
	}

	return socket_send_private(socket, chat, buffer[:n], message_id)
}

// Reads a tapped button from a received message. accepted is false, without
// an error, when the message is not a button reply, answers a message other
// than target_id, or comes from someone other than respondent. Empty filters
// accept everything. WhatsApp lets every member of a group tap, and tap more
// than once, so a bot that wants one answer records that it has handled it.
// The result borrows message.protobuf.
socket_button_reply_read :: proc(
	socket: ^Socket,
	message: ^Socket_Message,
	target_id: string = "",
	respondent: string = "",
) -> (
	reply: Button_Reply,
	accepted: bool,
	err: Socket_Error,
) {
	if socket == nil || message == nil {
		return {}, false, {kind = .Invalid_State}
	}

	decoded, e := button_reply_decode(message.protobuf)
	if e.kind == .Not_A_Button_Reply {
		return {}, false, {}
	}

	if e.kind != .None {
		return {}, false, {kind = .Buttons_Message_Failed, buttons = e}
	}

	if target_id != "" && decoded.target_id != target_id {
		return {}, false, {}
	}

	if respondent != "" && !socket_same_user(socket, message.participant, respondent) {
		return {}, false, {}
	}

	return decoded, true, {}
}
