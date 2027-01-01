# beacon_chain
# Copyright (c) 2026-2027 Status Research & Development GmbH
# Licensed and distributed under either of
#   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
#   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
# at your option. This file may not be copied, modified, or distributed except according to those terms.

{.push raises: [], gcsafe.}

import
  ../crypto,
  ../datatypes/[base, constants]

const
  # https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/specs/gloas/builder.md#constants
  DOMAIN_BUILDER_REQUEST_AUTH* = DomainType([byte 0x0b, 0x00, 0x00, 0x01])
  MAX_BUILDER_AUTH_DATA_SIZE: int64 = 4096

  # https://github.com/ethereum/builder-specs/blob/441cb56362034022ca50d5f38104f004af250171/specs/gloas/validator.md#modified-constants
  BUILDER_PROPOSAL_DELAY_TOLERANCE_GLOAS* = 500.milliseconds

  # https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/types/gloas/builder_entry.yaml
  MAX_BUILDER_ENTRIES*: int64 = 64
  MAX_BUILDER_URL_SIZE*: int64 = 2048
  MAX_BUILDER_PUBKEYS*: int64 = 64

type
  BuilderRequestAuthData* = ByteList[Limit MAX_BUILDER_AUTH_DATA_SIZE]
  BuilderPubkeyList* = List[ValidatorPubKey, Limit MAX_BUILDER_PUBKEYS]
  BuilderUrlString* = BoundedString[Limit MAX_BUILDER_URL_SIZE]

  # https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/specs/gloas/validator.md#builderrequestauth
  BuilderRequestAuth* = object
    data*: BuilderRequestAuthData
    slot*: Slot

  # https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/specs/gloas/validator.md#signedbuilderrequestauth
  SignedBuilderRequestAuth* = object
    message*: BuilderRequestAuth
    signature*: ValidatorSig

  # https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/specs/gloas/validator.md#builderpreferences
  BuilderPreferences* = object
    max_execution_payment*: Gwei

  # https://github.com/ethereum/builder-specs/blob/5aef563dc3532a5009fef02bae97ca563ec28e5b/specs/gloas/validator.md#builderpreferences
  BuilderPreferencesRequest* = object
    preferences*: BuilderPreferences
    auth*: SignedBuilderRequestAuth

  # https://github.com/ethereum/beacon-APIs/blob/e76cf1c173be80101e130266cd08f9a108442a97/types/gloas/builder_entry.yaml
  BuilderEntry* = object
    url*: BuilderUrlString
    auth*: SignedBuilderRequestAuth
    builder_pubkeys*: BuilderPubkeyList
    max_execution_payment*: Gwei
    min_bid*: Gwei
    builder_boost_factor*: uint64

  BuilderConfig* = object
    min_bid*: Gwei
    builder_boost_factor*: uint64
    builders*: List[BuilderEntry, Limit MAX_BUILDER_ENTRIES]

  # Resolved version from either keymanager API or cli config
  ResolvedBuilderEntry* = object
    url*: string
    auth_data*: BuilderRequestAuthData
    builder_pubkeys*: BuilderPubkeyList
    max_execution_payment*: Gwei
    min_bid*: Gwei
    builder_boost_factor*: uint64

  ResolvedBuilderEntryList* = List[ResolvedBuilderEntry, Limit MAX_BUILDER_ENTRIES]

  ResolvedBuilderConfig* = object
    min_bid*: Gwei
    builder_boost_factor*: uint64
    builders*: ResolvedBuilderEntryList
