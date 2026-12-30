package whatsapp_test

import "core:testing"
import wa "shared:whatsapp"

@(test)
binary_node_decode_requires_exactly_one_complete_node :: proc(t: ^testing.T) {
	// Flags, LIST_8, list length, receipt tag, trailing byte.
	wire := [5]u8{0, 248, 1, 7, 0}

	document, valid := wa.binary_node_decode(wire[:4])
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, valid.kind, wa.Binary_Node_Error_Kind.None)
	testing.expect_value(t, document.root.tag, "receipt")
	_, truncated := wa.binary_node_decode(wire[:3])
	testing.expect_value(t, truncated.kind, wa.Binary_Node_Error_Kind.Truncated)
	_, trailing := wa.binary_node_decode(wire[:])
	testing.expect_value(t, trailing.kind, wa.Binary_Node_Error_Kind.Trailing_Data)
}

@(test)
binary_node_decode_unpacks_a_colon_in_an_id :: proc(t: ^testing.T) {
	// Flags, LIST_8, list length, receipt and id tags, NIBBLE_8 with an odd
	// length of four bytes. WhatsApp packs the colon of "12345:0" as 12.
	wire := [11]u8{0, 248, 3, 7, 8, 255, 128 | 4, 0x12, 0x34, 0x5c, 0x0f}

	document, valid := wa.binary_node_decode(wire[:])
	defer wa.binary_document_destroy(&document)

	testing.expect_value(t, valid.kind, wa.Binary_Node_Error_Kind.None)
	id, found := wa.node_attr(document.root, "id")
	testing.expect(t, found)
	testing.expect_value(t, id, "12345:0")

	// 13 and 14 stand for no character.
	for nibble in u8(13) ..= 14 {
		wire[9] = 0x50 | nibble
		_, unknown := wa.binary_node_decode(wire[:])
		testing.expect_value(t, unknown.kind, wa.Binary_Node_Error_Kind.Invalid_Packed_String)
	}
}
