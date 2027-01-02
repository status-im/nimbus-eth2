# beacon_chain
# Copyright (c) 2018-2026 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [].}
{.used.}

import std/[strutils, tables]
import httputils, stew/base10
import chronos/apps/http/httpserver
import chronos/unittest2/asynctests
import ../beacon_chain/spec/eth2_apis/eth2_rest_serialization,
       ../beacon_chain/validator_client/[api, common, scoring, fallback_service,
                                         duties_service]
import ../beacon_chain/validators/validator_pool

when defined(metrics):
  import ../beacon_chain/validators/[activity_metrics, validator_duties]
  from ../beacon_chain/validator_client/attestation_service {.all.} import
    serveAttestations
  from ./testblockutil import MockPrivKeys, `[]`

const
  HostNames = [
    "[2001:db8::1]",
    "127.0.0.1",
    "hostname.com",
    "localhost",
    "username:password@[2001:db8::1]",
    "username:password@127.0.0.1",
    "username:password@hostname.com",
    "username:password@localhost",
  ]

  GoodTestVectors = [
    ("http://$1",
     "ok(http://$1)"),
    ("http://$1?q=query",
     "ok(http://$1?q=query)"),
    ("http://$1?q=query#anchor",
     "ok(http://$1?q=query#anchor)"),
    ("http://$1/subpath/",
     "ok(http://$1/subpath/)"),
    ("http://$1/subpath/q=query",
     "ok(http://$1/subpath/q=query)"),
    ("http://$1/subpath/q=query#anchor",
     "ok(http://$1/subpath/q=query#anchor)"),
    ("http://$1/subpath",
     "ok(http://$1/subpath)"),
    ("http://$1/subpath?q=query",
     "ok(http://$1/subpath?q=query)"),
    ("http://$1/subpath?q=query#anchor",
     "ok(http://$1/subpath?q=query#anchor)"),

    ("https://$1",
     "ok(https://$1)"),
    ("https://$1?q=query",
     "ok(https://$1?q=query)"),
    ("https://$1?q=query#anchor",
     "ok(https://$1?q=query#anchor)"),
    ("https://$1/subpath/",
     "ok(https://$1/subpath/)"),
    ("https://$1/subpath/q=query",
     "ok(https://$1/subpath/q=query)"),
    ("https://$1/subpath/q=query#anchor",
     "ok(https://$1/subpath/q=query#anchor)"),
    ("https://$1/subpath",
     "ok(https://$1/subpath)"),
    ("https://$1/subpath?q=query",
     "ok(https://$1/subpath?q=query)"),
    ("https://$1/subpath?q=query#anchor",
     "ok(https://$1/subpath?q=query#anchor)"),

    ("$1:5052",
     "ok(http://$1:5052)"),
    ("$1:5052?q=query",
     "ok(http://$1:5052?q=query)"),
    ("$1:5052?q=query#anchor",
     "ok(http://$1:5052?q=query#anchor)"),
    ("$1:5052/subpath/",
     "ok(http://$1:5052/subpath/)"),
    ("$1:5052/subpath/q=query",
     "ok(http://$1:5052/subpath/q=query)"),
    ("$1:5052/subpath/q=query#anchor",
     "ok(http://$1:5052/subpath/q=query#anchor)"),
    ("$1:5052/subpath",
     "ok(http://$1:5052/subpath)"),
    ("$1:5052/subpath?q=query",
     "ok(http://$1:5052/subpath?q=query)"),
    ("$1:5052/subpath?q=query#anchor",
     "ok(http://$1:5052/subpath?q=query#anchor)"),

    ("bnode://$1:5052",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052?q=query",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052?q=query#anchor",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052/subpath/",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052/subpath/q=query",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052/subpath/q=query#anchor",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052/subpath",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052/subpath?q=query",
     "err(Unknown scheme value)"),
    ("bnode://$1:5052/subpath?q=query#anchor",
     "err(Unknown scheme value)"),

    ("//$1:5052",
     "ok(http://$1:5052)"),
    ("//$1:5052?q=query",
     "ok(http://$1:5052?q=query)"),
    ("//$1:5052?q=query#anchor",
     "ok(http://$1:5052?q=query#anchor)"),
    ("//$1:5052/subpath/",
     "ok(http://$1:5052/subpath/)"),
    ("//$1:5052/subpath/q=query",
     "ok(http://$1:5052/subpath/q=query)"),
    ("//$1:5052/subpath/q=query#anchor",
     "ok(http://$1:5052/subpath/q=query#anchor)"),
    ("//$1:5052/subpath",
     "ok(http://$1:5052/subpath)"),
    ("//$1:5052/subpath?q=query",
     "ok(http://$1:5052/subpath?q=query)"),
    ("//$1:5052/subpath?q=query#anchor",
     "ok(http://$1:5052/subpath?q=query#anchor)"),

    ("//$1", "err(Missing port number)"),
    ("//$1?q=query", "err(Missing port number)"),
    ("//$1?q=query#anchor", "err(Missing port number)"),
    ("//$1/subpath/", "err(Missing port number)"),
    ("//$1/subpath/q=query", "err(Missing port number)"),
    ("//$1/subpath/q=query#anchor", "err(Missing port number)"),
    ("//$1/subpath", "err(Missing port number)"),
    ("//$1/subpath?q=query", "err(Missing port number)"),
    ("//$1/subpath?q=query#anchor", "err(Missing port number)"),

    ("$1", "err(Missing port number)"),
    ("$1?q=query", "err(Missing port number)"),
    ("$1?q=query#anchor", "err(Missing port number)"),
    ("$1/subpath/", "err(Missing port number)"),
    ("$1/subpath/q=query", "err(Missing port number)"),
    ("$1/subpath/q=query#anchor", "err(Missing port number)"),
    ("$1/subpath", "err(Missing port number)"),
    ("$1/subpath?q=query", "err(Missing port number)"),
    ("$1/subpath?q=query#anchor", "err(Missing port number)"),

    ("", "err(Missing hostname)")
  ]

  ObolBeaconRequestTestVector = """
[
  {
    "validator_index": "1",
    "slot": "1",
    "selection_proof": "0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
  },
  {
    "slot": "2",
    "validator_index": "2",
    "selection_proof": "0x2b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
  },
  {
    "validator_index": "3",
    "selection_proof": "0x3b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505",
    "slot": "3"
  },
  {
    "selection_proof": "0x4b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505",
    "validator_index": "4",
    "slot": "4"
  }
]"""
  ObolBeaconResponseTestVector = """
{
  "data": [
    {
      "validator_index": "1",
      "slot": "1",
      "selection_proof": "0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    },
    {
      "validator_index": "2",
      "slot": "2",
      "selection_proof": "0x2b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    },
    {
      "validator_index": "3",
      "slot": "3",
      "selection_proof": "0x3b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    },
    {
      "validator_index": "4",
      "slot": "4",
      "selection_proof": "0x4b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    }
  ]
}"""
  ObolBeaconResponseTestVectorObject = [
    (
      validator_index: RestValidatorIndex(1),
      slot: Slot(1),
      selection_proof: "1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    ),
    (
      validator_index: RestValidatorIndex(2),
      slot: Slot(2),
      selection_proof: "2b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    ),
    (
      validator_index: RestValidatorIndex(3),
      slot: Slot(3),
      selection_proof: "3b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    ),
    (
      validator_index: RestValidatorIndex(4),
      slot: Slot(4),
      selection_proof: "4b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    )
  ]
  ObolSyncRequestTestVector = """
[
  {
    "validator_index": "1",
    "slot": "1",
    "subcommittee_index": "1",
    "selection_proof": "0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
  },
  {
    "validator_index": "2",
    "subcommittee_index": "2",
    "slot": "2",
    "selection_proof": "0x2b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
  },
  {
    "subcommittee_index": "3",
    "validator_index": "3",
    "slot": "3",
    "selection_proof": "0x3b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
  },
  {
    "validator_index": "4",
    "slot": "4",
    "selection_proof": "0x4b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505",
    "subcommittee_index": "4"
  }
]"""
  ObolSyncResponseTestVector = """
{
  "data": [
    {
      "validator_index": "1",
      "slot": "1",
      "subcommittee_index": "1",
      "selection_proof": "0x1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    },
    {
      "validator_index": "2",
      "subcommittee_index": "2",
      "slot": "2",
      "selection_proof": "0x2b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    },
    {
      "subcommittee_index": "3",
      "validator_index": "3",
      "slot": "3",
      "selection_proof": "0x3b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    },
    {
      "validator_index": "4",
      "slot": "4",
      "selection_proof": "0x4b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505",
      "subcommittee_index": "4"
    }
  ]
}"""
  ObolSyncResponseTestVectorObject = [
    (
      validator_index: RestValidatorIndex(1),
      slot: Slot(1),
      subcommittee_index: 1'u64,
      selection_proof: "1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    ),
    (
      validator_index: RestValidatorIndex(2),
      slot: Slot(2),
      subcommittee_index: 2'u64,
      selection_proof: "2b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    ),
    (
      validator_index: RestValidatorIndex(3),
      slot: Slot(3),
      subcommittee_index: 3'u64,
      selection_proof: "3b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    ),
    (
      validator_index: RestValidatorIndex(4),
      slot: Slot(4),
      subcommittee_index: 4'u64,
      selection_proof: "4b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505cc411d61252fb6cb3fa0017b679f8bb2305b26a285fa2737f175668d0dff91cc1b66ac1fb663c9bc59509846d6ec05345bd908eda73e670af888da41af171505"
    )
  ]

type
  TestDecodeTypes = seq[RestBeaconCommitteeSelection] |
                    seq[RestSyncCommitteeSelection]

  AttestationDataTuple* = tuple[
    slot: uint64,
    index: uint64,
    beacon_block_root: string,
    source: uint64,
    target: uint64
  ]

  AttestationBitsObject = object
    data: CommitteeValidatorsBits

  SyncCommitteeBitsObject = object
    data: SyncCommitteeAggregationBits

RestJson.useDefaultSerializationFor(
  AttestationBitsObject,
  SyncCommitteeBitsObject
)

const
  AttestationDataVectors = [
    # Attestation score with block monitoring enabled (perfect).
    ((6002798'u64, 10'u64, "22242212", 187586'u64, 187587'u64),
     ("22242212", 6002798'u64), "<perfect>"),
    ((6002811'u64, 24'u64, "26ec78d6", 187586'u64, 187587'u64),
     ("26ec78d6", 6002811'u64), "<perfect>"),
    ((6002821'u64, 11'u64, "10c6d1a2", 187587'u64, 187588'u64),
     ("10c6d1a2", 6002821'u64), "<perfect>"),
    ((6002836'u64, 15'u64, "42354ded", 187587'u64, 187588'u64),
     ("42354ded", 6002836'u64), "<perfect>"),
    ((6002859'u64, 10'u64, "97d8ac69", 187588'u64, 187589'u64),
     ("97d8ac69", 6002859'u64), "<perfect>"),
    # Attestation score with block monitoring enabled #1 (not perfect).
    ((6002871'u64, 25'u64, "524a9e2b", 187588'u64, 187589'u64),
     ("524a9e2b", 6002870'u64), "375177.5000"),
    ((6002871'u64, 25'u64, "524a9e2b", 187588'u64, 187589'u64),
     ("524a9e2b", 6002869'u64), "375177.3333"),
    ((6002871'u64, 25'u64, "524a9e2b", 187588'u64, 187589'u64),
     ("524a9e2b", 6002868'u64), "375177.2500"),
    ((6002871'u64, 25'u64, "524a9e2b", 187588'u64, 187589'u64),
     ("524a9e2b", 6002867'u64), "375177.2000"),
    ((6002871'u64, 25'u64, "524a9e2b", 187588'u64, 187589'u64),
     ("524a9e2b", 6002866'u64), "375177.1667"),
    # Attestation score with block monitoring enabled #2 (not perfect).
    ((6002962'u64, 14'u64, "22a19d87", 187591'u64, 187592'u64),
     ("22a19d87", 6002961'u64), "375183.5000"),
    ((6002962'u64, 14'u64, "22a19d87", 187591'u64, 187592'u64),
     ("22a19d87", 6002960'u64), "375183.3333"),
    ((6002962'u64, 14'u64, "22a19d87", 187591'u64, 187592'u64),
     ("22a19d87", 6002959'u64), "375183.2500"),
    ((6002962'u64, 14'u64, "22a19d87", 187591'u64, 187592'u64),
     ("22a19d87", 6002958'u64), "375183.2000"),
    ((6002962'u64, 14'u64, "22a19d87", 187591'u64, 187592'u64),
     ("22a19d87", 6002957'u64), "375183.1667"),
    # Attestation score with block monitoring disabled #1.
    ((6003217'u64, 52'u64, "5e945218", 187599'u64, 187600'u64),
     ("00000000", 0'u64), "375199.0000"),
    ((6003217'u64, 52'u64, "5e945218", 187598'u64, 187600'u64),
     ("00000000", 0'u64), "375198.0000"),
    ((6003217'u64, 52'u64, "5e945218", 187597'u64, 187600'u64),
     ("00000000", 0'u64), "375197.0000"),
    ((6003217'u64, 52'u64, "5e945218", 187596'u64, 187600'u64),
     ("00000000", 0'u64), "375196.0000"),
    ((6003217'u64, 52'u64, "5e945218", 187595'u64, 187600'u64),
     ("00000000", 0'u64), "375195.0000"),
    # Attestation score with block monitoring disabled #2.
    ((6003257'u64, 9'u64, "7bfa464e", 187600'u64, 187601'u64),
     ("00000000", 0'u64), "375201.0000"),
    ((6003257'u64, 9'u64, "7bfa464e", 187599'u64, 187601'u64),
     ("00000000", 0'u64), "375200.0000"),
    ((6003257'u64, 9'u64, "7bfa464e", 187598'u64, 187601'u64),
     ("00000000", 0'u64), "375199.0000"),
    ((6003257'u64, 9'u64, "7bfa464e", 187597'u64, 187601'u64),
     ("00000000", 0'u64), "375198.0000"),
    ((6003257'u64, 9'u64, "7bfa464e", 187596'u64, 187601'u64),
     ("00000000", 0'u64), "375197.0000"),
  ]

  AggregatedDataVectors = [
    ("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01", "<perfect>"),
    ("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", "0.2500"),
    ("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", "0.5000"),
    ("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", "0.7500"),
    ("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe01", "0.9995"),
    ("0x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000101", "0.0005"),
  ]

  ContributionDataVectors = [
    ("0xffffffffffffffffffffffffffff7f7f", "0.9844"),
    ("0xffffffffffffffffffffffff7f7f7f7f", "0.9688"),
    ("0xffffffffffffffffffff7f7f7f7f7f7f", "0.9531"),
    ("0xffffffffffffffff7f7f7f7f7f7f7f7f", "0.9375"),
    ("0xffffffffffff7f7f7f7f7f7f7f7f7f7f", "0.9219"),
    ("0xffffffff7f7f7f7f7f7f7f7f7f7f7f7f", "0.9062"),
    ("0xffff7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "0.8906"),
    ("0x7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "0.8750"),
    ("0xffffffffffffffffffffffffffffffff", "<perfect>")
  ]

  SyncMessageDataVectors = [
    # Sync committee messages score with block monitoring enabled (perfect)
    (6002798'u64, "22242212", "22242212", 6002798'u64, Opt.some(false),
     "<perfect>"),
    (6002811'u64, "26ec78d6", "26ec78d6", 6002811'u64, Opt.some(false),
     "<perfect>"),
    (6002836'u64, "42354ded", "42354ded", 6002836'u64, Opt.some(false),
     "<perfect>"),
    (6002859'u64, "97d8ac69", "97d8ac69", 6002859'u64, Opt.some(false),
     "<perfect>"),
    # Sync committee messages score when beacon node is optimistically synced
    (6002798'u64, "22242212", "22242212", 6002798'u64, Opt.some(true),
     "<bad>"),
    (6002811'u64, "26ec78d6", "26ec78d6", 6002811'u64, Opt.some(true),
     "<bad>"),
    (6002836'u64, "42354ded", "42354ded", 6002836'u64, Opt.some(true),
     "<bad>"),
    (6002859'u64, "97d8ac69", "97d8ac69", 6002859'u64, Opt.some(true),
     "<bad>"),
    # Sync committee messages score with block monitoring enabled (not perfect)
    (6002797'u64, "22242212", "22242212", 6002798'u64, Opt.some(false),
     "1.5000"),
    (6002809'u64, "26ec78d6", "26ec78d6", 6002811'u64, Opt.some(false),
     "1.3333"),
    (6002826'u64, "42354ded", "42354ded", 6002836'u64, Opt.some(false),
     "1.0909"),
    (6002819'u64, "97d8ac69", "97d8ac69", 6002859'u64, Opt.some(false),
     "1.0244"),
    # Sync committee messages score with block monitoring disabled
    (6002797'u64, "00000000", "22242212", 6002798'u64, Opt.some(false),
     "0.1334"),
    (6002809'u64, "00000000", "26ec78d6", 6002811'u64, Opt.some(false),
     "0.1520"),
    (6002826'u64, "00000000", "42354ded", 6002836'u64, Opt.some(false),
     "0.2586"),
    (6002819'u64, "00000000", "97d8ac69", 6002859'u64, Opt.some(false),
     "0.5931"),
  ]

  AttestationBitsVectors = [
    ([("0xff01", Slot(0), 0'u64), ("0xff01", Slot(0), 0'u64)], 8),
    ([("0xff01", Slot(0), 0'u64), ("0xff01", Slot(1), 0'u64)], 16),
    ([("0xff01", Slot(0), 0'u64), ("0xff01", Slot(0), 1'u64)], 16)
  ]

  UInt256ScoreVectors = [
    ("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
     "0x0000000000000000000000000000000000000000000000000000000000000001",
     "0"),
    ("0x10",
     "0x10",
     "32")
  ]

proc init(t: typedesc[Eth2Digest], data: string): Eth2Digest =
  let length = len(data)
  var dst = Eth2Digest()
  try:
    hexToByteArray(data.toOpenArray(0, len(data) - 1),
                   dst.data.toOpenArray(0, (length div 2) - 1))
  except ValueError:
    discard
  dst

proc init(t: typedesc[ProduceAttestationDataResponse],
          ad: AttestationDataTuple): ProduceAttestationDataResponse =
  ProduceAttestationDataResponse(data: AttestationData(
    slot: Slot(ad.slot), index: ad.index,
    beacon_block_root: Eth2Digest.init(ad.beacon_block_root),
    source: Checkpoint(epoch: Epoch(ad.source)),
    target: Checkpoint(epoch: Epoch(ad.target))
  ))

proc init(t: typedesc[phase0.Attestation], bits: string,
          slot: Slot = GENESIS_SLOT, index: uint64 = 0'u64): phase0.Attestation =
  let
    jdata = "{\"data\":\"" & bits & "\"}"
    bits =
      try:
        RestJson.decode(jdata, AttestationBitsObject)
      except SerializationError as exc:
        raiseAssert "Serialization error from [" & $exc.name & "]: " & $exc.msg
  phase0.Attestation(aggregation_bits: bits.data,
                     data: AttestationData(slot: slot, index: index))

proc init(t: typedesc[GetAggregatedAttestationResponse],
          bits: string): GetAggregatedAttestationResponse =
  GetAggregatedAttestationResponse(data: phase0.Attestation.init(bits))

proc init(t: typedesc[ProduceSyncCommitteeContributionResponse],
          bits: string): ProduceSyncCommitteeContributionResponse =
  let
    jdata = "{\"data\":\"" & bits & "\"}"
    bits =
      try:
        RestJson.decode(jdata, SyncCommitteeBitsObject)
      except SerializationError as exc:
        raiseAssert "Serialization error from [" & $exc.name & "]: " & $exc.msg
  ProduceSyncCommitteeContributionResponse(data: SyncCommitteeContribution(
    aggregation_bits: bits.data
  ))

proc init(t: typedesc[GetBlockRootResponse],
          optimistic: Opt[bool], root: Eth2Digest): GetBlockRootResponse =
  GetBlockRootResponse(data: RestRoot(root: root), execution_optimistic: optimistic)

proc createRootsSeen(
       root: tuple[root: string, slot: uint64]): Table[Eth2Digest, Slot] =
  var res: Table[Eth2Digest, Slot]
  res[Eth2Digest.init(root.root)] = Slot(root.slot)
  res

suite "Validator Client test suite":

  proc decodeBytes[T: TestDecodeTypes](
       t: typedesc[T],
       value: openArray[byte],
       contentType: Opt[ContentTypeData] = Opt.none(ContentTypeData)
     ): RestResult[T] =
    let mediaType =
      if contentType.isNone():
        ApplicationJsonMediaType
      else:
        if isWildCard(contentType.get().mediaType):
          return err("Incorrect Content-Type")
        contentType.get().mediaType

    if mediaType == ApplicationJsonMediaType:
      try:
        ok RestJson.decode(value, T)
      except SerializationError:
        err("Serialization error")
    else:
      err("Content-Type not supported")

  proc submitBeaconCommitteeSelectionsPlain(
         body: seq[RestBeaconCommitteeSelection]
       ): RestPlainResponse {.
       rest, endpoint: "/eth/v1/validator/beacon_committee_selections",
       meth: MethodPost.}
    ## https://ethereum.github.io/beacon-APIs/#/Validator/submitBeaconCommitteeSelections

  proc submitSyncCommitteeSelectionsPlain(
         body: seq[RestSyncCommitteeSelection]
       ): RestPlainResponse {.
       rest, endpoint: "/eth/v1/validator/sync_committee_selections",
       meth: MethodPost.}
    ## https://ethereum.github.io/beacon-APIs/#/Validator/submitSyncCommitteeSelections

  proc createServer(address: TransportAddress,
                    process: HttpProcessCallback, secure: bool): HttpServerRef =
    let
      socketFlags = {ServerFlags.TcpNoDelay, ServerFlags.ReuseAddr}
      res = HttpServerRef.new(address, process, socketFlags = socketFlags)
    res.get()

  when defined(metrics):
    asyncTest "serveAttestations() records metrics per published attestation":
      proc metricValue(collector: Collector, metricName: string): float64 =
        var res = NaN
        collector.collect do (name: string, value: float64,
                              labels, labelValues: openArray[string],
                              timestamp: Time):
          if name == metricName:
            res = value
        res

      proc activityCounts(): tuple[sent, delayCount: float64] =
        {.gcsafe.}:
          (metricValue(beacon_attestations_sent, "beacon_attestations_sent_total"),
           metricValue(beacon_attestation_sent_delay,
                       "beacon_attestation_sent_delay_count"))

      var
        publishStatus = Http200
        publishRequests = 0
        submittedAttestations = 0
      proc process(r: RequestFence): Future[HttpResponseRef] {.async.} =
        if r.isErr():
          return defaultResponse()
        let
          request = r.get()
          body = await request.getBody()
        if request.uri.path == "/eth/v2/beacon/pool/attestations":
          inc publishRequests
          submittedAttestations =
            RestJson.decode(body, seq[electra.SingleAttestation]).len
          return await request.respond(publishStatus, "")
        if request.uri.path.startsWith("/api/v1/eth2/sign/"):
          return await request.respond(Http400, "Signing rejected")
        return await request.respond(Http404, "Page not found")

      let server = createServer(initTAddress("127.0.0.1:0"), process, false)
      server.start()
      defer:
        await server.stop()
        await server.closeWait()

      var timeParams = defaultRuntimeConfig.timeParams
      timeParams.SLOT_DURATION = 1.seconds
      let
        uri = parseUri("http://" & $server.instance.localAddress)
        node = BeaconNodeServerRef.init(uri, 0).tryGet()
        fork = Fork(current_version: defaultRuntimeConfig.ELECTRA_FORK_VERSION)
        beaconClock = BeaconClock.init(timeParams, getTime().toUnix().uint64).get()
        vc = ValidatorClientRef(
          config: ValidatorClientConf(beaconNodeMode: BeaconNodeMode.Fallback),
          beaconNodes: @[node], timeParams: timeParams, beaconClock: beaconClock,
          forkConfig: Opt.some({ConsensusFork.Electra:
            ForkConfigItem(version: fork.current_version)}.toTable))
        service = AttestationServiceRef(client: vc)
        slot = Slot(1)
      vc.fallbackService = await FallbackServiceRef.init(vc)

      for (localCount, remoteCount, status, expected) in [
          (10, 0, Http200, 10), (8, 2, Http200, 8), (10, 0, Http500, 0),
          (0, 2, Http200, 0), (1, 0, Http200, 1)]:
        var registered: seq[RegisteredAttestation]
        for i in 0 ..< localCount + remoteCount:
          let
            index = ValidatorIndex(i)
            privateKey = MockPrivKeys[index]
            pubkey = privateKey.toPubKey().toPubKey()
            validator =
              if i < localCount:
                AttachedValidator(kind: ValidatorKind.Local,
                  data: KeystoreData(kind: KeystoreKind.Local,
                    pubkey: pubkey, privateKey: privateKey))
              else:
                AttachedValidator(kind: ValidatorKind.Remote,
                  data: KeystoreData(kind: KeystoreKind.Remote, pubkey: pubkey),
                  clients: @[(node.client, RemoteSignerInfo(pubkey: pubkey))])
          registered.add RegisteredAttestation(validator: validator,
            validator_index: index, data: AttestationData(slot: slot))

        publishStatus = status
        publishRequests = 0
        node.status = RestBeaconNodeStatus.Synced
        let
          countsBefore = activityCounts()
          statistics = await service.serveAttestations(slot, fork, registered)
          countsAfter = activityCounts()
        check:
          publishRequests == 1
          submittedAttestations == localCount
          statistics == (registered.len, expected, registered.len - expected)
          countsAfter.sent - countsBefore.sent == expected.float64
          countsAfter.delayCount - countsBefore.delayCount == expected.float64

  test "normalizeUri() test vectors":
    for hostname in HostNames:
      for vector in GoodTestVectors:
        let expect = vector[1] % (hostname)
        check $normalizeUri(parseUri(vector[0] % (hostname))) == expect

  asyncTest "/eth/v1/validator/beacon_committee_selections " &
            "serialization/deserialization test":
    var clientRequest: seq[byte]
    proc process(r: RequestFence): Future[HttpResponseRef] {.async.} =
      if r.isOk():
        let request = r.get()
        case request.uri.path
        of "/eth/v1/validator/beacon_committee_selections":
          clientRequest = await request.getBody()
          let headers = HttpTable.init([("Content-Type", "application/json")])
          return await request.respond(Http200, ObolBeaconResponseTestVector,
                                       headers)
        else:
          return await request.respond(Http404, "Page not found")
      else:
        return defaultResponse()

    let  server = createServer(initTAddress("127.0.0.1:0"), process, false)
    server.start()
    defer:
      await server.stop()
      await server.closeWait()

    let
      serverAddress = server.instance.localAddress
      flags = {RestClientFlag.CommaSeparatedArray}
      remoteUri = "http://" & $serverAddress
      client =
        block:
          let res = RestClientRef.new(remoteUri, flags = flags)
          check res.isOk()
          res.get()
      selections =
        block:
          let res = decodeBytes(
            seq[RestBeaconCommitteeSelection],
            ObolBeaconRequestTestVector.toOpenArrayByte(
              0, len(ObolBeaconRequestTestVector) - 1))
          check res.isOk()
          res.get()

    defer:
      await client.closeWait()

    let resp = await client.submitBeaconCommitteeSelectionsPlain(selections)
    check:
      resp.status == 200
      resp.contentType == MediaType.init("application/json")

    let request =
      block:
        let res = decodeBytes(
          seq[RestBeaconCommitteeSelection],
          clientRequest)
        check res.isOk()
        res.get()

    let response = block:
      let res = decodeBytes(SubmitBeaconCommitteeSelectionsResponse,
                            resp.data, resp.contentType)
      check res.isOk()
      res.get()

    check:
      len(request) == len(selections)
      len(response.data) == len(ObolBeaconResponseTestVectorObject)

    # Checking response
    for index, item in response.data.pairs():
      check:
        item.validator_index ==
          ObolBeaconResponseTestVectorObject[index].validator_index
        item.slot ==
          ObolBeaconResponseTestVectorObject[index].slot
        item.selection_proof.toHex() ==
          ObolBeaconResponseTestVectorObject[index].selection_proof

    # Checking request
    for index, item in selections.pairs():
      check:
        item.validator_index == request[index].validator_index
        item.slot == request[index].slot
        item.selection_proof.toHex() == request[index].selection_proof.toHex()

  asyncTest "/eth/v1/validator/sync_committee_selections " &
            "serialization/deserialization test":
    var clientRequest: seq[byte]
    proc process(r: RequestFence): Future[HttpResponseRef] {.async.} =
      if r.isOk():
        let request = r.get()
        case request.uri.path
        of "/eth/v1/validator/sync_committee_selections":
          clientRequest = await request.getBody()
          let headers = HttpTable.init([("Content-Type", "application/json")])
          return await request.respond(Http200, ObolSyncResponseTestVector,
                                       headers)
        else:
          return await request.respond(Http404, "Page not found")
      else:
        return defaultResponse()

    let  server = createServer(initTAddress("127.0.0.1:0"), process, false)
    server.start()
    defer:
      await server.stop()
      await server.closeWait()

    let
      serverAddress = server.instance.localAddress
      flags = {RestClientFlag.CommaSeparatedArray}
      remoteUri = "http://" & $serverAddress
      client =
        block:
          let res = RestClientRef.new(remoteUri, flags = flags)
          check res.isOk()
          res.get()
      selections =
        block:
          let res = decodeBytes(
            seq[RestSyncCommitteeSelection],
            ObolSyncRequestTestVector.toOpenArrayByte(
              0, len(ObolSyncRequestTestVector) - 1))
          check res.isOk()
          res.get()

    defer:
      await client.closeWait()

    let resp = await client.submitSyncCommitteeSelectionsPlain(selections)
    check:
      resp.status == 200
      resp.contentType == MediaType.init("application/json")

    let request =
      block:
        let res = decodeBytes(
          seq[RestSyncCommitteeSelection],
          clientRequest)
        check res.isOk()
        res.get()

    let response = block:
      let res = decodeBytes(SubmitSyncCommitteeSelectionsResponse,
                            resp.data, resp.contentType)
      check res.isOk()
      res.get()

    check:
      len(request) == len(selections)
      len(response.data) == len(ObolSyncResponseTestVectorObject)

    # Checking response
    for index, item in response.data.pairs():
      check:
        item.validator_index ==
          ObolSyncResponseTestVectorObject[index].validator_index
        item.slot ==
          ObolSyncResponseTestVectorObject[index].slot
        item.selection_proof.toHex() ==
          ObolSyncResponseTestVectorObject[index].selection_proof
        item.subcommittee_index == request[index].subcommittee_index

    # Checking request
    for index, item in selections.pairs():
      check:
        item.validator_index == request[index].validator_index
        item.slot == request[index].slot
        item.subcommittee_index == request[index].subcommittee_index
        item.selection_proof.toHex() == request[index].selection_proof.toHex()

  test "getAttestationDataScore() test vectors":
    for vector in AttestationDataVectors:
      let
        adata = ProduceAttestationDataResponse.init(vector[0])
        roots = createRootsSeen(vector[1])
        score = shortScore(roots.getAttestationDataScore(adata))
      check score == vector[2]

  test "getAggregatedAttestationDataScore() test vectors":
    for vector in AggregatedDataVectors:
      let
        adata = GetAggregatedAttestationResponse.init(vector[0])
        score = shortScore(getAggregatedAttestationDataScore(adata))
      check score == vector[1]

  test "getAggregatedAttestationDataScore() default test":
    let
      adata = GetAggregatedAttestationResponse(
        data: LowestScoreAggregatedAttestation)
      score = shortScore(getAggregatedAttestationDataScore(adata))
    check:
      score == "0.0000"
      isLowestScoreAggregatedAttestation(adata.data) == true

  test "checkAggregationBitsLength() test":
    const
      Phase0Max = MAX_VALIDATORS_PER_COMMITTEE
      ElectraMax = MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT

    func phase0Bits(len: uint64): ForkedAttestation =
      ForkedAttestation(
        kind: ConsensusFork.Phase0,
        phase0Data: phase0.Attestation(
          aggregation_bits: CommitteeValidatorsBits(BitSeq.init(int(len)))))

    func electraBits(fork: ConsensusFork, len: uint64): ForkedAttestation =
      ForkedAttestation.init(
        electra.Attestation(
          aggregation_bits: electra.AggregationBits(BitSeq.init(int(len)))),
        fork)

    func gloasBits(fork: ConsensusFork, len: uint64): ForkedAttestation =
      ForkedAttestation.init(
        gloas.Attestation(aggregation_bits: BitSeq.init(int(len))), fork)

    check:
      checkAggregationBitsLength(phase0Bits(0)).isOk()
      checkAggregationBitsLength(phase0Bits(Phase0Max)).isOk()
      checkAggregationBitsLength(phase0Bits(Phase0Max + 1)).isErr()
      checkAggregationBitsLength(phase0Bits(ElectraMax)).isErr()

    for fork in [ConsensusFork.Electra, ConsensusFork.Fulu]:
      check:
        checkAggregationBitsLength(electraBits(fork, 0)).isOk()
        checkAggregationBitsLength(electraBits(fork, ElectraMax)).isOk()
        checkAggregationBitsLength(electraBits(fork, ElectraMax + 1)).isErr()
        checkAggregationBitsLength(electraBits(fork, ElectraMax + 7)).isErr()

    for fork in [ConsensusFork.Gloas, ConsensusFork.Heze]:
      check:
        checkAggregationBitsLength(gloasBits(fork, 0)).isOk()
        checkAggregationBitsLength(gloasBits(fork, ElectraMax)).isOk()
        checkAggregationBitsLength(gloasBits(fork, ElectraMax + 1)).isErr()

    check:
      checkAggregationBitsLength(SyncCommitteeContribution()).isOk()

  asyncTest "getAggregatedAttestationV2() aggregation_bits length test":
    const MaxLength = MAX_VALIDATORS_PER_COMMITTEE * MAX_COMMITTEES_PER_SLOT

    var bitsLength = 0
    proc process(r: RequestFence): Future[HttpResponseRef] {.async.} =
      if r.isOk():
        let request = r.get()
        case request.uri.path
        of "/eth/v2/validator/aggregate_attestation":
          # Mimic a malicious or faulty beacon node which does not respect the
          # `aggregation_bits` bound of the fork.
          let
            attestation = ForkedAttestation.init(
              electra.Attestation(
                aggregation_bits:
                  electra.AggregationBits(BitSeq.init(bitsLength))),
              ConsensusFork.Electra)
            headers = HttpTable.init([
              ("Content-Type", "application/json"),
              ("Eth-Consensus-Version", "electra")])
          return await request.respond(Http200, RestJson.encode(attestation),
                                       headers)
        else:
          return await request.respond(Http404, "Page not found")
      else:
        return defaultResponse()

    let server = createServer(initTAddress("127.0.0.1:0"), process, false)
    server.start()
    defer:
      await server.stop()
      await server.closeWait()

    let
      remoteUri = "http://" & $server.instance.localAddress
      beaconNodes = @[BeaconNodeServerRef.init(parseUri(remoteUri), 0).tryGet()]
      vconf = ValidatorClientConf.load(
        cmdLine = mapIt(["--beacon-node=" & remoteUri], it))
      vc = ValidatorClientRef(
        config: vconf,
        beaconNodes: beaconNodes,
        timeParams: defaultRuntimeConfig.timeParams)

    vc.fallbackService = await FallbackServiceRef.init(vc)

    proc getAggregate(strategy: ApiStrategyKind,
                      length: int): Future[Opt[ForkedAttestation]] {.async.} =
      # Each unexpected response marks the node as such, so restore the status
      # before every request to keep the node selectable.
      beaconNodes[0].status = RestBeaconNodeStatus.Synced
      bitsLength = length
      try:
        Opt.some(await vc.getAggregatedAttestationV2(
          Slot(5), Eth2Digest(), CommitteeIndex(0), strategy))
      except ValidatorApiError:
        Opt.none(ForkedAttestation)

    for strategy in [ApiStrategyKind.First, ApiStrategyKind.Best,
                     ApiStrategyKind.Priority]:
      block:
        let res = await getAggregate(strategy, int(MaxLength))
        check:
          res.isSome()
          res.get().kind == ConsensusFork.Electra
          lenu64(res.get().electraData.aggregation_bits) == MaxLength
          beaconNodes[0].status == RestBeaconNodeStatus.Synced
      block:
        let res = await getAggregate(strategy, int(MaxLength) + 7)
        check:
          res.isNone()
          beaconNodes[0].status == RestBeaconNodeStatus.UnexpectedResponse

  test "getProduceBlockResponseV3Score() default test":
    let
      bdata1 = ProduceBlockResponseV3()
      bdata2 = ProduceBlockResponseV3(
        consensusValue: Opt.some(UInt256.zero)
      )
      bdata3 = ProduceBlockResponseV3(
        executionValue: Opt.some(UInt256.zero),
      )
      bdata4 = ProduceBlockResponseV3(
        consensusValue: Opt.some(UInt256.zero),
        executionValue: Opt.some(UInt256.zero)
      )
    check:
      shortScore(getProduceBlockResponseV3Score(bdata1)) == "0"
      shortScore(getProduceBlockResponseV3Score(bdata2)) == "0"
      shortScore(getProduceBlockResponseV3Score(bdata3)) == "0"
      shortScore(getProduceBlockResponseV3Score(bdata4)) == "0"

  test "getSyncCommitteeContributionDataScore() test vectors":
    for vector in ContributionDataVectors:
      let
        adata = ProduceSyncCommitteeContributionResponse.init(vector[0])
        score = shortScore(getSyncCommitteeContributionDataScore(adata))
      check score == vector[1]

  test "getSyncCommitteeMessageDataScore() test vectors":
    for vector in SyncMessageDataVectors:
      let
        roots = createRootsSeen((vector[1], vector[0]))
        rdata = GetBlockRootResponse.init(vector[4], Eth2Digest.init(vector[2]))
        currentSlot = Slot(vector[3])
        score = shortScore(getSyncCommitteeMessageDataScore(roots, currentSlot,
                                                            rdata))
      check:
        score == vector[5]

  test "getProduceBlockResponseV3Score() test vectors":
    for vector in UInt256ScoreVectors:
      let
        value1 = strictParse(vector[0], UInt256, 16).get()
        value2 = strictParse(vector[1], UInt256, 16).get()
        bdata = ProduceBlockResponseV3(
          executionValue: Opt.some(value1),
          consensusValue: Opt.some(value2)
        )
      check shortScore(getProduceBlockResponseV3Score(bdata)) == vector[2]

  test "getUniqueVotes() test vectors":
    for vector in AttestationBitsVectors:
      let
        a1 = phase0.Attestation.init(vector[0][0][0], vector[0][0][1],
                                     vector[0][0][2])
        a2 = phase0.Attestation.init(vector[0][1][0], vector[0][1][1],
                                     vector[0][1][2])
      check getUniqueVotes([a1, a2]) == vector[1]

  asyncTest "firstSuccessParallel() API timeout test":
    let
      uri = parseUri("http://127.0.0.1/")
      beaconNodes = @[BeaconNodeServerRef.init(uri, 0).tryGet()]
      vconf = ValidatorClientConf.load(
        cmdLine = mapIt(["--beacon-node=http://127.0.0.1"], it))
      epoch = Epoch(1)
      strategy = ApiStrategyKind.Priority

    var gotCancellation = false
    var vc = ValidatorClientRef(config: vconf, beaconNodes: beaconNodes)
    vc.fallbackService = await FallbackServiceRef.init(vc)

    proc getTestDuties(client: RestClientRef,
                       epoch: Epoch): Future[RestPlainResponse] {.async.} =
      try:
        await sleepAsync(1.seconds)
      except CancelledError as exc:
        gotCancellation = true
        raise exc

    const
      RequestName = "getTestDuties"

    let response = vc.firstSuccessParallel(
      RestPlainResponse,
      uint64,
      100.milliseconds,
      AllBeaconNodeStatuses,
      {BeaconNodeRole.Duties},
      getTestDuties(it, epoch)):
        check:
          apiResponse.isErr()
          apiResponse.error ==
            "Timeout exceeded while awaiting for the response"
        ApiResponse[uint64].err(apiResponse.error)

    check:
      response.isErr()
      gotCancellation == true

  asyncTest "bestSuccess() API hard timeout test":
    let
      uri = parseUri("http://127.0.0.1/")
      beaconNodes = @[BeaconNodeServerRef.init(uri, 0).tryGet()]
      vconf = ValidatorClientConf.load(
        cmdLine = mapIt(["--beacon-node=http://127.0.0.1"], it))
      epoch = Epoch(1)
      strategy = ApiStrategyKind.Priority

    var gotCancellation = false
    var vc = ValidatorClientRef(config: vconf, beaconNodes: beaconNodes)
    vc.fallbackService = await FallbackServiceRef.init(vc)

    proc getTestDuties(client: RestClientRef,
                       epoch: Epoch): Future[RestPlainResponse] {.async.} =
      try:
        await sleepAsync(1.seconds)
      except CancelledError as exc:
        gotCancellation = true
        raise exc

    proc getTestScore(data: uint64): float64 = Inf

    const
      RequestName = "getTestDuties"

    let response = vc.bestSuccess(
      RestPlainResponse,
      uint64,
      float64,
      50.milliseconds,
      100.milliseconds,
      AllBeaconNodeStatuses,
      {BeaconNodeRole.Duties},
      getTestDuties(it, epoch),
      getTestScore(itresponse)):
        check:
          apiResponse.isErr()
          apiResponse.error ==
            "Timeout exceeded while awaiting for the response"
        ApiResponse[uint64].err(apiResponse.error)

    check:
      response.isErr()
      gotCancellation == true

  asyncTest "bestSuccess() API soft timeout test":
    let
      strategy = ApiStrategyKind.Best
      beaconNodes = @[
        BeaconNodeServerRef.init(parseUri("http://127.0.0.1/"), 0).tryGet(),
        BeaconNodeServerRef.init(parseUri("http://127.0.0.2/"), 1).tryGet(),
        BeaconNodeServerRef.init(parseUri("http://127.0.0.3/"), 2).tryGet(),
        BeaconNodeServerRef.init(parseUri("http://127.0.0.4/"), 3).tryGet()
      ]
      vconf = ValidatorClientConf.load(
        cmdLine = mapIt([
          "--beacon-node=http://127.0.0.1",
          "--beacon-node=http://127.0.0.2",
          "--beacon-node=http://127.0.0.3",
          "--beacon-node=http://127.0.0.4"
        ], it))
      epoch = Epoch(1)

    let
      vc = newClone(ValidatorClient(config: vconf, beaconNodes: beaconNodes))

    vc.fallbackService = await FallbackServiceRef.init(vc)

    proc getIndex(hostname: string): int =
      case hostname
      of "127.0.0.1": 0
      of "127.0.0.2": 1
      of "127.0.0.3": 2
      of "127.0.0.4": 3
      else: -1

    proc init(t: typedesc[RestPlainResponse], data: string): RestPlainResponse =
      RestPlainResponse(
        status: 200,
        contentType: Opt.some(getContentType("text/plain").get()),
        data: stringToBytes(data)
      )

    template generateTestProcedures(
      tm1, tm2, tm3, tm4: untyped,
      rsps1, rsps2, rsps3, rsps4: static string,
      rspu1, rspu2, rspu3, rspu4: static uint64,
      score1, score2, score3, score4: static float64
    ) =
      proc getTestDuties(
          client: RestClientRef,
          epoch: Epoch
      ): Future[RestPlainResponse] {.async: (raises: [CancelledError]).} =
        let index = getIndex(client.address.hostname)
        try:
          case index
          of 0:
            await sleepAsync(tm1)
            events[0].fire()
            RestPlainResponse.init(rsps1)
          of 1:
            await sleepAsync(tm2)
            events[1].fire()
            RestPlainResponse.init(rsps2)
          of 2:
            await sleepAsync(tm3)
            events[2].fire()
            RestPlainResponse.init(rsps3)
          of 3:
            await sleepAsync(tm4)
            events[3].fire()
            RestPlainResponse.init(rsps4)
          else:
            raiseAssert "Should not be here"
        except CancelledError as exc:
          cancellations[index] = true
          events[index].fire()
          raise exc

      proc getTestScore(data: uint64): float64 =
        case data
        of rspu1:
          score1
        of rspu2:
          score2
        of rspu3:
          score3
        of rspu4:
          score4
        else:
          raiseAssert "Should not be here"

    const
      RequestName = "getTestDuties"

    block:
      let events = @[
        newAsyncEvent(), newAsyncEvent(), newAsyncEvent(), newAsyncEvent()
      ]
      var cancellations = @[false, false, false, false]

      generateTestProcedures(
        1500.milliseconds,
        900.milliseconds,
        600.milliseconds,
        1200.milliseconds,
        "0", "10", "100", "1000",
        0'u64, 10'u64, 100'u64, 1000'u64,
        0'f64, 10'f64, 100'f64, 1000'f64
      )

      let
        response =
          vc.bestSuccess(
            RestPlainResponse,
            uint64,
            float64,
            500.milliseconds,
            1000.milliseconds,
            AllBeaconNodeStatuses,
            {BeaconNodeRole.Duties},
            getTestDuties(it, epoch),
            getTestScore(itresponse)):
              if apiResponse.isErr():
                ApiResponse[uint64].err(apiResponse.error)
              else:
                let response = apiResponse.get()
                case response.status
                of 200:
                  ApiResponse[uint64].ok(
                    Base10.decode(uint64, response.data).get())
                else:
                  ApiResponse[uint64].ok(0'u64)
        pendingFutures = events.mapIt(it.wait())

      await allFutures(pendingFutures)

      check:
        cancellations == @[true, false, false, true]
        response.isOk()
        response.get() == 100'u64

    block:
      let events = @[
        newAsyncEvent(), newAsyncEvent(), newAsyncEvent(), newAsyncEvent()
      ]
      var cancellations = @[false, false, false, false]

      generateTestProcedures(
        1500.milliseconds,
        100.milliseconds,
        1200.milliseconds,
        1100.milliseconds,
        "0", "10", "100", "1000",
        0'u64, 10'u64, 100'u64, 1000'u64,
        0'f64, 10'f64, 100'f64, 1000'f64
      )

      let
        response =
          vc.bestSuccess(
            RestPlainResponse,
            uint64,
            float64,
            500.milliseconds,
            1000.milliseconds,
            AllBeaconNodeStatuses,
            {BeaconNodeRole.Duties},
            getTestDuties(it, epoch),
            getTestScore(itresponse)):
              if apiResponse.isErr():
                ApiResponse[uint64].err(apiResponse.error)
              else:
                let response = apiResponse.get()
                case response.status
                of 200:
                  ApiResponse[uint64].ok(
                    Base10.decode(uint64, response.data).get())
                else:
                  ApiResponse[uint64].ok(0'u64)
        pendingFutures = events.mapIt(it.wait())

      await allFutures(pendingFutures)

      check:
        cancellations == @[true, false, true, true]
        response.isOk()
        response.get() == 10'u64

    block:
      let events = @[
        newAsyncEvent(), newAsyncEvent(), newAsyncEvent(), newAsyncEvent()
      ]
      var cancellations = @[false, false, false, false]

      generateTestProcedures(
        1500.milliseconds,
        100.milliseconds,
        300.milliseconds,
        1200.milliseconds,
        "0", "10", "100", "1000",
        0'u64, 10'u64, 100'u64, 1000'u64,
        0'f64, 10'f64, 100'f64, 1000'f64
      )

      let
        response =
          vc.bestSuccess(
            RestPlainResponse,
            uint64,
            float64,
            500.milliseconds,
            1000.milliseconds,
            AllBeaconNodeStatuses,
            {BeaconNodeRole.Duties},
            getTestDuties(it, epoch),
            getTestScore(itresponse)):
              if apiResponse.isErr():
                ApiResponse[uint64].err(apiResponse.error)
              else:
                let response = apiResponse.get()
                case response.status
                of 200:
                  ApiResponse[uint64].ok(
                    Base10.decode(uint64, response.data).get())
                else:
                  ApiResponse[uint64].ok(0'u64)
        pendingFutures = events.mapIt(it.wait())

      await allFutures(pendingFutures)

      check:
        cancellations == @[true, false, false, true]
        response.isOk()
        response.get() == 100'u64

  test "getLiveness() response deserialization test":
    proc generateLivenessResponse(T: typedesc[string],
                                  start, count, modv: int): string =
      var res: seq[string]
      for index in start ..< (start + count):
        let
          validator = Base10.toString(uint64(index))
          visibility = if index mod modv == 0: "true" else: "false"
        res.add("{\"index\":\"" & validator & "\",\"is_live\":" &
                visibility & "}")
      "{\"data\":[" & res.join(",") & "]}"

    proc generateLivenessResponse(
      T: typedesc[RestLivenessItem],
      start, count, modv: int
    ): seq[RestLivenessItem] =
      var res: seq[RestLivenessItem]
      for index in start ..< (start + count):
        let visibility = if index mod modv == 0: true else: false
        res.add(RestLivenessItem(index: ValidatorIndex(uint64(index)),
                                 is_live: visibility))
      res

    const Tests = [(0, 2_000_000, 3)]

    for test in Tests:
      let
        datastr = string.generateLivenessResponse(
          test[0], test[1], test[2])
        data = stringToBytes(datastr)
        contentType = getContentType("application/json").get()
        res = decodeBytes(GetValidatorsLivenessResponse,
                          data, Opt.some(contentType))
        expect = RestLivenessItem.generateLivenessResponse(
          test[0], test[1], test[2])
      check:
        res.isOk()
        res.get().data == expect

    let vector = stringToBytes(
      "{\"data\":[{\"index\":\"100000\",\"epoch\":\"202919\",\"is_live\":true}]}")

    let contentType = getContentType("application/json").tryGet()
    let res = decodeBytes(
      GetValidatorsLivenessResponse, vector, Opt.some(contentType))
    check:
      res.isOk()
      len(res.get().data) == 1
      res.get().data[0].index == 100000
      res.get().data[0].is_live == true

  test "parseRoles() test":
    check parseRoles("").tryGet() == AllBeaconNodeRoles

    check:
      parseRoles("roles=duties").tryGet() == {BeaconNodeRole.Duties}
      parseRoles("roles=attestation-data").tryGet() ==
        {BeaconNodeRole.AttestationData}
      parseRoles("roles=attestation-publish").tryGet() ==
        {BeaconNodeRole.AttestationPublish}
      parseRoles("roles=aggregated-data").tryGet() ==
        {BeaconNodeRole.AggregatedData}
      parseRoles("roles=aggregated-publish").tryGet() ==
        {BeaconNodeRole.AggregatedPublish}
      parseRoles("roles=block-data").tryGet() ==
        {BeaconNodeRole.BlockProposalData}
      parseRoles("roles=block-publish").tryGet() ==
        {BeaconNodeRole.BlockProposalPublish}
      parseRoles("roles=sync-data").tryGet() ==
        {BeaconNodeRole.SyncCommitteeData}
      parseRoles("roles=sync-publish").tryGet() ==
        {BeaconNodeRole.SyncCommitteePublish}
      parseRoles("roles=payload-attestation-data").tryGet() ==
        {BeaconNodeRole.PayloadAttestationData}
      parseRoles("roles=payload-attestation-publish").tryGet() ==
        {BeaconNodeRole.PayloadAttestationPublish}

    check:
      parseRoles("roles=attestation").tryGet() ==
        {BeaconNodeRole.AttestationData, BeaconNodeRole.AttestationPublish}
      parseRoles("roles=aggregated").tryGet() ==
        {BeaconNodeRole.AggregatedData, BeaconNodeRole.AggregatedPublish}
      parseRoles("roles=block").tryGet() ==
        {BeaconNodeRole.BlockProposalData, BeaconNodeRole.BlockProposalPublish}
      parseRoles("roles=sync").tryGet() ==
        {BeaconNodeRole.SyncCommitteeData, BeaconNodeRole.SyncCommitteePublish}
      parseRoles("roles=payload-attestation").tryGet() ==
        {BeaconNodeRole.PayloadAttestationData,
         BeaconNodeRole.PayloadAttestationPublish}
      parseRoles("roles=data").tryGet() ==
        {BeaconNodeRole.AttestationData, BeaconNodeRole.AggregatedData,
         BeaconNodeRole.BlockProposalData, BeaconNodeRole.SyncCommitteeData,
         BeaconNodeRole.PayloadAttestationData}
      parseRoles("roles=publish").tryGet() ==
        {BeaconNodeRole.AttestationPublish, BeaconNodeRole.AggregatedPublish,
         BeaconNodeRole.BlockProposalPublish,
         BeaconNodeRole.SyncCommitteePublish,
         BeaconNodeRole.PayloadAttestationPublish}
      parseRoles("roles=all").tryGet() == AllBeaconNodeRoles

    check:
      parseRoles("roles=no-timecheck").tryGet() ==
        AllBeaconNodeRoles + {BeaconNodeRole.NoTimeCheck}
      parseRoles("roles=data,no-timecheck").tryGet() ==
        {BeaconNodeRole.AttestationData, BeaconNodeRole.AggregatedData,
         BeaconNodeRole.BlockProposalData, BeaconNodeRole.SyncCommitteeData,
         BeaconNodeRole.PayloadAttestationData, BeaconNodeRole.NoTimeCheck}

    check:
      AllBeaconNodeRoles == {
        BeaconNodeRole.Duties,
        BeaconNodeRole.AttestationData, BeaconNodeRole.AttestationPublish,
        BeaconNodeRole.AggregatedData, BeaconNodeRole.AggregatedPublish,
        BeaconNodeRole.BlockProposalData, BeaconNodeRole.BlockProposalPublish,
        BeaconNodeRole.SyncCommitteeData, BeaconNodeRole.SyncCommitteePublish,
        BeaconNodeRole.PayloadAttestationData,
        BeaconNodeRole.PayloadAttestationPublish}

    check:
      parseRoles(
        "roles=payload-attestation-data,payload-attestation-publish").tryGet() ==
        {BeaconNodeRole.PayloadAttestationData,
         BeaconNodeRole.PayloadAttestationPublish}
      parseRoles("roles=attestation-data,sync-publish").tryGet() ==
        {BeaconNodeRole.AttestationData, BeaconNodeRole.SyncCommitteePublish}
      parseRoles("roles=data,duties,publish").tryGet() == AllBeaconNodeRoles

    check:
      parseRoles("roles=test").isErr()
      parseRoles("roles=attestation-data,fake").isErr()

  proc attesterDutiesTestPubkey(index: ValidatorIndex): ValidatorPubKey =
    # Keys are deserialized lazily, any distinct 48 bytes are good enough here.
    var res: ValidatorPubKey
    res.blob[0 .. 7] = uint64(index).toBytesBE()
    res

  proc attesterDutiesTestRoot(value: byte): Eth2Digest =
    var res: Eth2Digest
    res.data[0] = value
    res

  proc attesterDutiesTestClient(
      server: HttpServerRef,
      validatorsCount: int
  ): Future[ValidatorClientRef] {.async.} =
    let
      uri = parseUri("http://" & $server.instance.localAddress)
      node = BeaconNodeServerRef.init(uri, 0).tryGet()
      vconf = ValidatorClientConf.load(
        cmdLine = mapIt(["--beacon-node=" & $uri], it))
      pool = (ref ValidatorPool)()

    for i in 0 ..< validatorsCount:
      let
        index = ValidatorIndex(i)
        pubkey = attesterDutiesTestPubkey(index)
        validator = AttachedValidator(
          kind: ValidatorKind.Local,
          data: KeystoreData(kind: KeystoreKind.Local, pubkey: pubkey))
      pool[].validators[pubkey] = validator
      pool[].setValidatorIndex(validator, index)

    node.status = RestBeaconNodeStatus.Synced
    let vc = ValidatorClientRef(
      config: vconf, beaconNodes: @[node], attachedValidators: pool,
      timeParams: defaultRuntimeConfig.timeParams)
    vc.fallbackService = await FallbackServiceRef.init(vc)
    vc

  proc attesterDutiesTestResponse(
      request: HttpRequestRef,
      dependentRoot: Eth2Digest
  ): Future[tuple[count: int, response: HttpResponseRef]] {.async.} =
    ## Answers with one duty for every validator index found in request.
    let
      body = await request.getBody()
      indices = RestJson.decode(body, seq[ValidatorIndex])
      epoch = Epoch(Base10.decode(
        uint64, request.uri.path.rsplit('/', 1)[^1]).tryGet())
    var data: seq[string]
    for index in indices:
      data.add(
        "{\"pubkey\":\"0x" & attesterDutiesTestPubkey(index).toHex() & "\"," &
        "\"validator_index\":\"" & $uint64(index) & "\"," &
        "\"committee_index\":\"0\"," &
        "\"committee_length\":\"1\"," &
        "\"committees_at_slot\":\"1\"," &
        "\"validator_committee_index\":\"0\"," &
        "\"slot\":\"" & $uint64(epoch.start_slot()) & "\"}")
    let
      headers = HttpTable.init([("Content-Type", "application/json")])
      response = await request.respond(
        Http200,
        "{\"dependent_root\":\"0x" & dependentRoot.data.toHex() & "\"," &
        "\"execution_optimistic\":false," &
        "\"data\":[" & data.join(",") & "]}", headers)
    (len(indices), response)

  asyncTest "pollForAttesterDuties() requests all validator index chunks":
    const
      ValidatorsCount = DutiesMaximumValidatorIds + 1
      AttesterDutiesPath = "/eth/v1/validator/duties/attester/"
    let
      epoch = Epoch(1)
      root = attesterDutiesTestRoot(1)
    var requests: seq[int]

    proc process(r: RequestFence): Future[HttpResponseRef] {.async.} =
      if r.isOk():
        let request = r.get()
        if request.uri.path.startsWith(AttesterDutiesPath):
          let res = await attesterDutiesTestResponse(request, root)
          requests.add(res.count)
          return res.response
        else:
          return await request.respond(Http404, "Page not found")
      else:
        return defaultResponse()

    let server = createServer(initTAddress("127.0.0.1:0"), process, false)
    server.start()
    defer:
      await server.stop()
      await server.closeWait()

    let
      vc = await attesterDutiesTestClient(server, ValidatorsCount)
      service = DutiesServiceRef(client: vc)

    defer:
      await vc.beaconNodes[0].client.closeWait()

    check:
      (await service.pollForAttesterDuties(epoch)) == ValidatorsCount
      requests == @[DutiesMaximumValidatorIds, 1]
      len(vc.attesters) == ValidatorsCount
      vc.attesterDependentRoots.getOrDefault(epoch) == root

    var missing = 0
    for i in 0 ..< ValidatorsCount:
      let pubkey = attesterDutiesTestPubkey(ValidatorIndex(i))
      if epoch notin vc.attesters.getOrDefault(pubkey).duties:
        inc(missing)
    check missing == 0

  asyncTest "pollForAttesterDuties() restarts when dependent_root changes":
    const
      ValidatorsCount = DutiesMaximumValidatorIds + 1
      AttesterDutiesPath = "/eth/v1/validator/duties/attester/"
    let
      epoch = Epoch(1)
      oldRoot = attesterDutiesTestRoot(1)
      newRoot = attesterDutiesTestRoot(2)
    var requests: seq[int]

    proc process(r: RequestFence): Future[HttpResponseRef] {.async.} =
      if r.isOk():
        let request = r.get()
        if request.uri.path.startsWith(AttesterDutiesPath):
          # Only the very first response still uses the old `dependent_root`,
          # as if a reorg happened between the first and the second chunk.
          let
            root = if len(requests) == 0: oldRoot else: newRoot
            res = await attesterDutiesTestResponse(request, root)
          requests.add(res.count)
          return res.response
        else:
          return await request.respond(Http404, "Page not found")
      else:
        return defaultResponse()

    let server = createServer(initTAddress("127.0.0.1:0"), process, false)
    server.start()
    defer:
      await server.stop()
      await server.closeWait()

    let
      vc = await attesterDutiesTestClient(server, ValidatorsCount)
      service = DutiesServiceRef(client: vc)

    defer:
      await vc.beaconNodes[0].client.closeWait()

    check:
      (await service.pollForAttesterDuties(epoch)) == ValidatorsCount
      # Both chunks are requested again after the `dependent_root` mismatch.
      requests == @[DutiesMaximumValidatorIds, 1, DutiesMaximumValidatorIds, 1]
      len(vc.attesters) == ValidatorsCount
      vc.attesterDependentRoots.getOrDefault(epoch) == newRoot

    var stale = 0
    for i in 0 ..< ValidatorsCount:
      let pubkey = attesterDutiesTestPubkey(ValidatorIndex(i))
      let duties = vc.attesters.getOrDefault(pubkey).duties
      if (epoch notin duties) or
         (duties.getOrDefault(epoch).dependentRoot != newRoot):
        inc(stale)
    check stale == 0
