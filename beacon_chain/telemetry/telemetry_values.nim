# beacon_chain
# Copyright (c) 2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

## Values of measurement events and their OTLP encoding.
##
## The payload of an event is a tree of strings, integers, booleans, lists
## and maps, which becomes the attributes of an OTLP log record: each field
## of the payload is one attribute, and nested values stay `AnyValue` maps
## and arrays. Only the messages and fields of the OTLP logs protocol that
## the events use are encoded here.
##
## https://github.com/open-telemetry/opentelemetry-proto/blob/v1.11.0/opentelemetry/proto/logs/v1/logs.proto

import stew/[byteutils, endians2]

type
  TelValueKind* {.pure.} = enum
    String, Int, Bool, List, Map

  TelValue* = object
    case kind*: TelValueKind
    of TelValueKind.String: str*: string
    of TelValueKind.Int: num*: int64
    of TelValueKind.Bool: flag*: bool
    of TelValueKind.List: items*: seq[TelValue]
    of TelValueKind.Map: fields*: seq[TelField]

  TelField* = tuple[key: string, value: TelValue]

  TelSeverity* {.pure.} = enum
    Info = 9
    Error = 17

func tv*(value: string): TelValue =
  TelValue(kind: TelValueKind.String, str: value)

func tv*(value: SomeInteger): TelValue =
  TelValue(kind: TelValueKind.Int, num: int64(value))

func tv*(value: bool): TelValue =
  TelValue(kind: TelValueKind.Bool, flag: value)

func tv*(value: seq[TelValue]): TelValue =
  TelValue(kind: TelValueKind.List, items: value)

func tmap*(fields: varargs[TelField]): TelValue =
  TelValue(kind: TelValueKind.Map, fields: @fields)

func ns*(value: uint64): TelValue =
  ## A count of nanoseconds: a decimal string, exact whatever reads it.
  tv($value)

func hex*(data: openArray[byte]): TelValue =
  ## Whole bytes in lowercase hex after `0x`.
  tv("0x" & toHex(data))

func missing*(reason: string): TelValue =
  ## A value that is not there, and why.
  tmap(("missing", tv(reason)))

func get*(value: TelValue, key: string): TelValue =
  ## The field ``key`` of a map; an empty map when there is none.
  if value.kind == TelValueKind.Map:
    for field in value.fields:
      if field.key == key:
        return field.value
  tmap()

func add*(value: var TelValue, key: string, field: TelValue) =
  doAssert value.kind == TelValueKind.Map
  value.fields.add (key, field)

# ----------------------------------------------------------------------------
# JSON, as in the fixtures of the event contract

func addJson(res: var string, value: string) =
  res.add '"'
  for c in value:
    case c
    of '"': res.add "\\\""
    of '\\': res.add "\\\\"
    of '\n': res.add "\\n"
    of '\r': res.add "\\r"
    of '\t': res.add "\\t"
    elif c < ' ':
      res.add "\\u00"
      res.add toHex([byte(c)])
    else:
      res.add c
  res.add '"'

func addJson*(res: var string, value: TelValue) =
  case value.kind
  of TelValueKind.String:
    res.addJson value.str
  of TelValueKind.Int:
    res.add $value.num
  of TelValueKind.Bool:
    res.add(if value.flag: "true" else: "false")
  of TelValueKind.List:
    res.add '['
    for i, item in value.items:
      if i > 0:
        res.add ','
      res.addJson item
    res.add ']'
  of TelValueKind.Map:
    res.add '{'
    for i, field in value.fields:
      if i > 0:
        res.add ','
      res.addJson field.key
      res.add ':'
      res.addJson field.value
    res.add '}'

func toJson*(value: TelValue): string =
  var res: string
  res.addJson value
  res

# ----------------------------------------------------------------------------
# Protobuf

const
  wireVarint = 0'u64
  wireFixed64 = 1'u64
  wireLen = 2'u64

func addVarint(res: var seq[byte], value: uint64) =
  var value = value
  while value >= 0x80:
    res.add byte(value and 0x7f) or 0x80
    value = value shr 7
  res.add byte(value)

func addTag(res: var seq[byte], field, wire: uint64) =
  res.addVarint (field shl 3) or wire

func addBytes(res: var seq[byte], field: uint64, value: openArray[byte]) =
  res.addTag field, wireLen
  res.addVarint uint64(value.len)
  res.add value

func addString(res: var seq[byte], field: uint64, value: string) =
  res.addBytes field, value.toOpenArrayByte(0, value.high)

func encodeKeyValue(key: string, value: TelValue): seq[byte]

func encodeAnyValue(value: TelValue): seq[byte] =
  ## `AnyValue`: the fields of a `oneof` are written even when they hold the
  ## default value.
  var res: seq[byte]
  case value.kind
  of TelValueKind.String:
    res.addString 1, value.str
  of TelValueKind.Bool:
    res.addTag 2, wireVarint
    res.addVarint uint64(value.flag)
  of TelValueKind.Int:
    res.addTag 3, wireVarint
    res.addVarint cast[uint64](value.num)
  of TelValueKind.List:
    # `ArrayValue`
    var list: seq[byte]
    for item in value.items:
      list.addBytes 1, encodeAnyValue(item)
    res.addBytes 5, list
  of TelValueKind.Map:
    # `KeyValueList`
    var list: seq[byte]
    for field in value.fields:
      list.addBytes 1, encodeKeyValue(field.key, field.value)
    res.addBytes 6, list
  res

func encodeKeyValue(key: string, value: TelValue): seq[byte] =
  var res: seq[byte]
  res.addString 1, key
  res.addBytes 2, encodeAnyValue(value)
  res

func encodeLogRecord*(
    eventName: string, timeUnixNs, observedUnixNs: uint64,
    severity: TelSeverity, attributes: openArray[TelField]): seq[byte] =
  ## A `LogRecord` that is an event: its name in `event_name`, the time of
  ## what it describes in `time_unix_nano`, no body.
  var res: seq[byte]
  res.addTag 1, wireFixed64
  res.add timeUnixNs.toBytesLE()
  res.addTag 2, wireVarint
  res.addVarint uint64(ord(severity))
  for attribute in attributes:
    res.addBytes 6, encodeKeyValue(attribute.key, attribute.value)
  res.addTag 11, wireFixed64
  res.add observedUnixNs.toBytesLE()
  res.addString 12, eventName
  res

func encodeResource*(attributes: openArray[TelField]): seq[byte] =
  ## A `Resource`.
  var res: seq[byte]
  for attribute in attributes:
    res.addBytes 1, encodeKeyValue(attribute.key, attribute.value)
  res

func encodeScope*(name, version: string): seq[byte] =
  ## An `InstrumentationScope`.
  var res: seq[byte]
  res.addString 1, name
  res.addString 2, version
  res

func encodeExportRequest*(
    resource, scope: openArray[byte],
    records: openArray[seq[byte]]): seq[byte] =
  ## An `ExportLogsServiceRequest` of the encoded log ``records`` of one
  ## resource and one instrumentation scope.
  var scopeLogs: seq[byte]
  scopeLogs.addBytes 1, scope
  for record in records:
    scopeLogs.addBytes 2, record
  var resourceLogs: seq[byte]
  resourceLogs.addBytes 1, resource
  resourceLogs.addBytes 2, scopeLogs
  var res: seq[byte]
  res.addBytes 1, resourceLogs
  res
