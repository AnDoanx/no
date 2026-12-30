from google.protobuf import descriptor as _descriptor
from google.protobuf import descriptor_pool as _descriptor_pool
from google.protobuf import symbol_database as _symbol_database
from google.protobuf.internal import builder as _builder

_sym_db = _symbol_database.Default()

DESCRIPTOR = _descriptor_pool.Default().AddSerializedFile(b'\n\x11match_proto.proto"\xec\x01\n\rStartUDPMatch\x12$\n\x04main\x18\x02 \x01(\x0b2\x16.StartUDPMatch.nested1\x1a\xb4\x01\n\x07nested1\x123\n\x0bregion_list\x18\x07 \x03(\x0b2\x1e.StartUDPMatch.nested1.nested2\x126\n\x0eclient_version\x18\x0c \x01(\x0b2\x1e.StartUDPMatch.nested1.nested3\x1a\x19\n\x07nested2\x12\x0e\n\x06region\x18\x03 \x01(\t\x1a!\n\x07nested3\x12\x16\n\x0eremote_version\x18\x08 \x01(\tb\x06proto3')

_globals = globals()
_builder.BuildMessageAndEnumDescriptors(DESCRIPTOR, _globals)
_builder.BuildTopDescriptorsAndMessages(DESCRIPTOR, 'match_proto_pb2', _globals)
if not _descriptor._USE_C_DESCRIPTORS:
    DESCRIPTOR._loaded_options = None
