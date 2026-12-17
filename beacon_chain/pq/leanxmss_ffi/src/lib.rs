// beacon_chain
// Copyright (c) 2026 Status Research & Development GmbH
// Licensed and distributed under either of
//   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
//   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
// at your option. This file may not be copied, modified, or distributed except according to those terms.

//! C ABI over leanVM for nimbus-eth2: leanXMSS signatures (`lean_xmss`), the
//! leanVRF tree (`lean_vm::lean_vrf`), and the prover and verifier of
//! signature aggregates (`lean_vm`), which run in this process.
//!
//! All functions are panic-safe: a panic inside leanVM is reported as a
//! failure instead of unwinding into the caller.
//!
//! Keys of both kinds are built over a range of leaf indices (leanXMSS) or of
//! slots (leanVRF), both ends included, as devnet keys are: a key pruned to a
//! range is another key than the full one, with another public key or root.
//! The cache of a key starts with its range.
//!
//! The transport of the measurement events of the node is in `otlp`.

pub mod otlp;

#[cfg(unix)]
#[global_allocator]
static ALLOCATOR: allocator::Jemalloc = allocator::Jemalloc;

use lean_vm::lean_vrf::{VRF_TREE_DEPTH, VRF_VALUE_LEN, VrfKey, VrfProof, verify_vrf_proof};
use lean_vm::{AggregateClaims, AggregateProof, OutputClaims};
use lean_xmss::internals::{PUBLIC_PARAM_LEN, key_values};
use lean_xmss::{
    LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, MESSAGE_LEN, PUB_KEY_SIZE,
    SECRET_KEY_LEN, SIG_SIZE,
};
use std::ops::RangeInclusive;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::OnceLock;

// The sizes of the C ABI, as `beacon_chain/spec/xmss.nim` declares them
const _: () = assert!(PUB_KEY_SIZE == 40);
const _: () = assert!(SIG_SIZE == 2264);
const _: () = assert!(SECRET_KEY_LEN == 32);
const _: () = assert!(MESSAGE_LEN == 40);
const _: () = assert!(PUBLIC_PARAM_LEN == 20);
const _: () = assert!(VRF_VALUE_LEN == 40);
const _: () = assert!(VRF_TREE_DEPTH == 32);

/// Byte size of a VRF proof: the slot's secret, then its leaf's 32 siblings.
const VRF_PROOF_SIZE: usize = VRF_VALUE_LEN * (VRF_TREE_DEPTH + 1);

/// The thread count for `threads` (0: one per core), at most `jobs`.
fn thread_count(threads: usize, jobs: usize) -> usize {
    let threads = if threads == 0 {
        std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1)
    } else {
        threads
    };
    threads.min(jobs.max(1))
}

/// Runs `job(i)` for every `i < count` on up to `threads` threads (0: one per
/// core), each result in its place.
fn run_many<T: Send>(count: usize, threads: usize, job: impl Fn(usize) -> Option<T> + Sync) -> Vec<Option<T>> {
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<T>>> =
        (0..count).map(|_| std::sync::Mutex::new(None)).collect();
    std::thread::scope(|scope| {
        for _ in 0..thread_count(threads, count) {
            scope.spawn(|| {
                loop {
                    let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if i >= count {
                        break;
                    }
                    if let Ok(Some(value)) = catch_unwind(AssertUnwindSafe(|| job(i))) {
                        *results[i].lock().unwrap() = Some(value);
                    }
                }
            });
        }
    });
    results.into_iter().map(|slot| slot.into_inner().unwrap()).collect()
}

/// The range `first..=last`, `None` when it is empty.
fn range(first: u32, last: u32) -> Option<RangeInclusive<u32>> {
    (first <= last).then_some(first..=last)
}

/// The 32 bytes at `seeds + 32 * i`.
///
/// # Safety
/// `seeds` must point to `32 * (i + 1)` readable bytes.
unsafe fn seed_at(seeds: *const u8, i: usize) -> [u8; 32] {
    unsafe { *(seeds.add(32 * i) as *const [u8; 32]) }
}

// ----------------------------------------------------------------------------
// leanXMSS

/// Opaque expanded secret key over a range of leaf indices.
pub struct LeanXmssKey {
    key: LeanXmssExpandedSecretKey,
    public_key: [u8; PUB_KEY_SIZE],
}

impl LeanXmssKey {
    fn new(key: LeanXmssExpandedSecretKey) -> Self {
        let public_key = key.public_key().to_bytes();
        Self { key, public_key }
    }
}

/// Generates the key of `seed` over the leaf indices `first..=last`, writing
/// its public key to `pubkey_out`. Hashes every one-time key of the range.
/// Returns null on failure or an empty range. Free with `leanxmss_key_free`.
///
/// # Safety
/// `seed` must point to 32 readable bytes and `pubkey_out` to 40 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_gen(
    seed: *const u8,
    first: u32,
    last: u32,
    pubkey_out: *mut u8,
) -> *mut LeanXmssKey {
    if seed.is_null() || pubkey_out.is_null() {
        return std::ptr::null_mut();
    }
    let (seed, Some(leaves)) = (unsafe { seed_at(seed, 0) }, range(first, last)) else {
        return std::ptr::null_mut();
    };
    match catch_unwind(|| LeanXmssExpandedSecretKey::pruned(&seed, leaves)) {
        Ok(Some(key)) => {
            let key = LeanXmssKey::new(key);
            unsafe { std::ptr::copy_nonoverlapping(key.public_key.as_ptr(), pubkey_out, PUB_KEY_SIZE) };
            Box::into_raw(Box::new(key))
        }
        _ => std::ptr::null_mut(),
    }
}

/// Generates `count` keys over the leaf indices `first..=last` in parallel on
/// up to `threads` threads (0: one per core). `seeds` holds `count` 32-byte
/// seeds back to back, `pubkeys_out` receives `count` 40-byte public keys and
/// `keys_out` `count` key pointers. Returns the number of keys generated; a
/// failed key is left null.
///
/// # Safety
/// Buffers must be valid for the sizes given above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_gen_many(
    seeds: *const u8,
    count: usize,
    first: u32,
    last: u32,
    threads: usize,
    pubkeys_out: *mut u8,
    keys_out: *mut *mut LeanXmssKey,
) -> usize {
    if count == 0 || seeds.is_null() || pubkeys_out.is_null() || keys_out.is_null() {
        return 0;
    }
    let seeds: Vec<[u8; 32]> = (0..count).map(|i| unsafe { seed_at(seeds, i) }).collect();
    let leaves = range(first, last);
    let keys = run_many(count, threads, |i| {
        LeanXmssExpandedSecretKey::pruned(&seeds[i], leaves.clone()?).map(LeanXmssKey::new)
    });
    let mut generated = 0;
    for (i, key) in keys.into_iter().enumerate() {
        let ptr = match key {
            Some(key) => {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        key.public_key.as_ptr(),
                        pubkeys_out.add(PUB_KEY_SIZE * i),
                        PUB_KEY_SIZE,
                    )
                };
                generated += 1;
                Box::into_raw(Box::new(key))
            }
            None => std::ptr::null_mut(),
        };
        unsafe { *keys_out.add(i) = ptr };
    }
    generated
}

/// Writes the 20-byte public parameter of the key of `seed` over the leaf
/// indices `first..=last`, the second half of its public key, to
/// `param_out`. Unlike key generation this is a single hash. Returns 1 on
/// success.
///
/// # Safety
/// `seed` must point to 32 readable bytes and `param_out` to 20 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_public_param(
    seed: *const u8,
    first: u32,
    last: u32,
    param_out: *mut u8,
) -> i32 {
    if seed.is_null() || param_out.is_null() {
        return 0;
    }
    let (seed, Some(leaves)) = (unsafe { seed_at(seed, 0) }, range(first, last)) else {
        return 0;
    };
    match catch_unwind(|| key_values(&seed, &leaves).0) {
        Ok(param) => {
            unsafe { std::ptr::copy_nonoverlapping(param.as_ptr(), param_out, PUBLIC_PARAM_LEN) };
            1
        }
        Err(_) => 0,
    }
}

/// Loads the key of `seed` from `cache`, the `cache_len` bytes of
/// `leanxmss_key_cache` (or of a `.xmss` record of the genesis tooling) for
/// the key with public key `pubkey`, instead of hashing its range. The cache
/// starts with the key's range and holds no secret; it is checked against
/// `pubkey`, and null is returned if it is not that of the key. Free with
/// `leanxmss_key_free`.
///
/// # Safety
/// `seed` must point to 32 readable bytes, `pubkey` to 40 and `cache` to
/// `cache_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_from_cache(
    seed: *const u8,
    pubkey: *const u8,
    cache: *const u8,
    cache_len: usize,
) -> *mut LeanXmssKey {
    if seed.is_null() || pubkey.is_null() || cache.is_null() {
        return std::ptr::null_mut();
    }
    let seed = unsafe { seed_at(seed, 0) };
    let public_key: &[u8; PUB_KEY_SIZE] = unsafe { &*(pubkey as *const [u8; PUB_KEY_SIZE]) };
    let cache = unsafe { std::slice::from_raw_parts(cache, cache_len) };
    match catch_unwind(|| {
        LeanXmssExpandedSecretKey::from_cache_bytes(
            &seed,
            &LeanXmssPublicKey::from_bytes(public_key),
            cache,
        )
    }) {
        Ok(Some(key)) => Box::into_raw(Box::new(LeanXmssKey::new(key))),
        _ => std::ptr::null_mut(),
    }
}

/// The `count` caches at `caches`, of `cache_lens` bytes each; `None` for a
/// null address.
///
/// # Safety
/// `caches` and `cache_lens` must hold `count` entries, each address readable
/// for its size.
unsafe fn caches_at<'a>(caches: *const *const u8, cache_lens: *const usize, count: usize) -> Vec<Option<&'a [u8]>> {
    (0..count)
        .map(|i| {
            let (cache, len) = unsafe { (*caches.add(i), *cache_lens.add(i)) };
            (!cache.is_null()).then(|| unsafe { std::slice::from_raw_parts(cache, len) })
        })
        .collect()
}

/// Writes the `count` results of `run_many` to `keys_out`, null for a
/// failure. Returns the number of keys.
///
/// # Safety
/// `keys_out` must have room for as many pointers as `keys` has entries.
unsafe fn store_keys<T>(keys: Vec<Option<T>>, keys_out: *mut *mut T) -> usize {
    let mut stored = 0;
    for (i, key) in keys.into_iter().enumerate() {
        let ptr = match key {
            Some(key) => {
                stored += 1;
                Box::into_raw(Box::new(key))
            }
            None => std::ptr::null_mut(),
        };
        unsafe { *keys_out.add(i) = ptr };
    }
    stored
}

/// `leanxmss_key_from_cache` for `count` keys in parallel on up to `threads`
/// threads (0: one per core). `seeds` holds `count` 32-byte seeds and
/// `pubkeys` `count` 40-byte public keys back to back; `caches` and
/// `cache_lens` the address and size of the cache of each key. `keys_out`
/// receives `count` key pointers, null for a cache that is refused. Returns
/// the number of keys loaded.
///
/// # Safety
/// Buffers must be valid for the sizes given above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_from_cache_many(
    seeds: *const u8,
    pubkeys: *const u8,
    caches: *const *const u8,
    cache_lens: *const usize,
    count: usize,
    threads: usize,
    keys_out: *mut *mut LeanXmssKey,
) -> usize {
    if count == 0
        || seeds.is_null()
        || pubkeys.is_null()
        || caches.is_null()
        || cache_lens.is_null()
        || keys_out.is_null()
    {
        return 0;
    }
    let seeds: Vec<[u8; 32]> = (0..count).map(|i| unsafe { seed_at(seeds, i) }).collect();
    let pubkeys: Vec<[u8; PUB_KEY_SIZE]> = (0..count)
        .map(|i| unsafe { *(pubkeys.add(PUB_KEY_SIZE * i) as *const [u8; PUB_KEY_SIZE]) })
        .collect();
    let caches = unsafe { caches_at(caches, cache_lens, count) };
    let keys = run_many(count, threads, |i| {
        LeanXmssExpandedSecretKey::from_cache_bytes(
            &seeds[i],
            &LeanXmssPublicKey::from_bytes(&pubkeys[i]),
            caches[i]?,
        )
        .map(LeanXmssKey::new)
    });
    unsafe { store_keys(keys, keys_out) }
}

/// Copies the cache of `key`, its range and one level of its tree, to the
/// `capacity` bytes at `cache_out` if it fits. Returns the size of the
/// cache, 0 on failure.
///
/// # Safety
/// `key` must be a live key and `cache_out` have `capacity` writable bytes;
/// `cache_out` may be null when `capacity` is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_cache(
    key: *const LeanXmssKey,
    cache_out: *mut u8,
    capacity: usize,
) -> usize {
    if key.is_null() {
        return 0;
    }
    let key = unsafe { &*key };
    match catch_unwind(AssertUnwindSafe(|| key.key.cache_to_bytes())) {
        Ok(cache) => {
            if cache.len() <= capacity && !cache_out.is_null() {
                unsafe { std::ptr::copy_nonoverlapping(cache.as_ptr(), cache_out, cache.len()) };
            }
            cache.len()
        }
        Err(_) => 0,
    }
}

/// Writes the first and the last leaf index that `key` signs at.
///
/// # Safety
/// `key` must be a live key; `first_out` and `last_out` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_leaves(
    key: *const LeanXmssKey,
    first_out: *mut u32,
    last_out: *mut u32,
) {
    if key.is_null() || first_out.is_null() || last_out.is_null() {
        return;
    }
    let leaves = unsafe { &*key }.key.leaf_indices();
    unsafe {
        *first_out = *leaves.start();
        *last_out = *leaves.end();
    }
}

/// Frees a key from `leanxmss_key_gen`. Null is ignored.
///
/// # Safety
/// `key` must come from this library and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_free(key: *mut LeanXmssKey) {
    if !key.is_null() {
        drop(unsafe { Box::from_raw(key) });
    }
}

/// Writes the public key of `key` to `pubkey_out` (40 bytes).
///
/// # Safety
/// `key` must be a live key; `pubkey_out` must have 40 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_public_key(key: *const LeanXmssKey, pubkey_out: *mut u8) {
    if key.is_null() || pubkey_out.is_null() {
        return;
    }
    let key = unsafe { &*key };
    unsafe { std::ptr::copy_nonoverlapping(key.public_key.as_ptr(), pubkey_out, PUB_KEY_SIZE) };
}

/// Signs the 40-byte `message` at `leaf_index`, writing 2264 bytes to
/// `signature_out`. Returns 1 on success, 0 when `leaf_index` is outside the
/// key's range.
///
/// # Safety
/// `key` must be a live key, `message` 40 readable bytes and `signature_out`
/// 2264 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_sign(
    key: *const LeanXmssKey,
    message: *const u8,
    leaf_index: u32,
    signature_out: *mut u8,
) -> i32 {
    if key.is_null() || message.is_null() || signature_out.is_null() {
        return 0;
    }
    let key = unsafe { &*key };
    if !key.key.leaf_indices().contains(&leaf_index) {
        return 0;
    }
    let message: [u8; MESSAGE_LEN] = unsafe { *(message as *const [u8; MESSAGE_LEN]) };
    match catch_unwind(AssertUnwindSafe(|| {
        lean_xmss::sign(&key.key, &message, leaf_index).to_bytes()
    })) {
        Ok(signature) => {
            unsafe { std::ptr::copy_nonoverlapping(signature.as_ptr(), signature_out, SIG_SIZE) };
            1
        }
        Err(_) => 0,
    }
}

/// Whether the 2264-byte `signature` is valid for `message` under `pubkey`
/// at the leaf index it embeds. Returns 1 if valid, 0 otherwise.
///
/// # Safety
/// `pubkey` and `message` must be 40 readable bytes, `signature` 2264.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_verify(
    pubkey: *const u8,
    message: *const u8,
    signature: *const u8,
) -> i32 {
    if pubkey.is_null() || message.is_null() || signature.is_null() {
        return 0;
    }
    let pubkey: &[u8; PUB_KEY_SIZE] = unsafe { &*(pubkey as *const [u8; PUB_KEY_SIZE]) };
    let message: &[u8; MESSAGE_LEN] = unsafe { &*(message as *const [u8; MESSAGE_LEN]) };
    let signature: &[u8; SIG_SIZE] = unsafe { &*(signature as *const [u8; SIG_SIZE]) };
    match catch_unwind(|| {
        lean_xmss::verify(
            &LeanXmssPublicKey::from_bytes(pubkey),
            message,
            &LeanXmssSignature::from_bytes(signature),
        )
    }) {
        Ok(true) => 1,
        _ => 0,
    }
}

// ----------------------------------------------------------------------------
// leanVRF

/// Opaque VRF key: a seed, its range of slots and one cached layer of its tree.
pub struct LeanVrfKey {
    key: VrfKey,
    root: [u8; VRF_VALUE_LEN],
}

impl LeanVrfKey {
    fn new(key: VrfKey) -> Self {
        let root = key.root();
        Self { key, root }
    }
}

/// Builds the VRF keys of `count` seeds over the slots `first..=last` in
/// parallel on up to `threads` threads (0: one per core). `seeds` holds
/// `count` 32-byte seeds back to back, `roots_out` receives `count` 40-byte
/// roots and `keys_out` `count` key pointers. Returns the number of keys
/// built; a failed key is left null. Free with `leanvrf_key_free`.
///
/// # Safety
/// Buffers must be valid for the sizes given above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_key_gen_many(
    seeds: *const u8,
    count: usize,
    first: u32,
    last: u32,
    threads: usize,
    roots_out: *mut u8,
    keys_out: *mut *mut LeanVrfKey,
) -> usize {
    if count == 0 || seeds.is_null() || roots_out.is_null() || keys_out.is_null() {
        return 0;
    }
    let seeds: Vec<[u8; 32]> = (0..count).map(|i| unsafe { seed_at(seeds, i) }).collect();
    let slots = range(first, last);
    let keys = run_many(count, threads, |i| {
        VrfKey::pruned(seeds[i], slots.clone()?).map(LeanVrfKey::new)
    });
    let mut built = 0;
    for (i, key) in keys.into_iter().enumerate() {
        let ptr = match key {
            Some(key) => {
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        key.root.as_ptr(),
                        roots_out.add(VRF_VALUE_LEN * i),
                        VRF_VALUE_LEN,
                    )
                };
                built += 1;
                Box::into_raw(Box::new(key))
            }
            None => std::ptr::null_mut(),
        };
        unsafe { *keys_out.add(i) = ptr };
    }
    built
}

/// Loads the VRF key of `seed` from `cache`, the `cache_len` bytes of
/// `leanvrf_key_cache` (the bytes after the root in a `.vrf` record of the
/// genesis tooling), without hashing its range. Null if the cache is
/// malformed or does not lead to `root`. Free with `leanvrf_key_free`.
///
/// # Safety
/// `seed` must point to 32 readable bytes, `root` to 40 and `cache` to
/// `cache_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_key_from_cache(
    seed: *const u8,
    root: *const u8,
    cache: *const u8,
    cache_len: usize,
) -> *mut LeanVrfKey {
    if seed.is_null() || root.is_null() || cache.is_null() {
        return std::ptr::null_mut();
    }
    let seed = unsafe { seed_at(seed, 0) };
    let root: &[u8; VRF_VALUE_LEN] = unsafe { &*(root as *const [u8; VRF_VALUE_LEN]) };
    let cache = unsafe { std::slice::from_raw_parts(cache, cache_len) };
    match catch_unwind(|| VrfKey::from_cache_bytes(seed, root, cache)) {
        Ok(Some(key)) => Box::into_raw(Box::new(LeanVrfKey::new(key))),
        _ => std::ptr::null_mut(),
    }
}

/// `leanvrf_key_from_cache` for `count` keys in parallel on up to `threads`
/// threads (0: one per core). `seeds` holds `count` 32-byte seeds and `roots`
/// `count` 40-byte roots back to back; `caches` and `cache_lens` the address
/// and size of the cache of each key. `keys_out` receives `count` key
/// pointers, null for a cache that is refused. Returns the number of keys
/// loaded.
///
/// # Safety
/// Buffers must be valid for the sizes given above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_key_from_cache_many(
    seeds: *const u8,
    roots: *const u8,
    caches: *const *const u8,
    cache_lens: *const usize,
    count: usize,
    threads: usize,
    keys_out: *mut *mut LeanVrfKey,
) -> usize {
    if count == 0
        || seeds.is_null()
        || roots.is_null()
        || caches.is_null()
        || cache_lens.is_null()
        || keys_out.is_null()
    {
        return 0;
    }
    let seeds: Vec<[u8; 32]> = (0..count).map(|i| unsafe { seed_at(seeds, i) }).collect();
    let roots: Vec<[u8; VRF_VALUE_LEN]> = (0..count)
        .map(|i| unsafe { *(roots.add(VRF_VALUE_LEN * i) as *const [u8; VRF_VALUE_LEN]) })
        .collect();
    let caches = unsafe { caches_at(caches, cache_lens, count) };
    let keys = run_many(count, threads, |i| {
        VrfKey::from_cache_bytes(seeds[i], &roots[i], caches[i]?).map(LeanVrfKey::new)
    });
    unsafe { store_keys(keys, keys_out) }
}

/// Copies the cache of `key`, its range and its cached layer, to the
/// `capacity` bytes at `cache_out` if it fits. Returns the size of the cache,
/// 0 on failure.
///
/// # Safety
/// `key` must be a live key and `cache_out` have `capacity` writable bytes;
/// `cache_out` may be null when `capacity` is 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_key_cache(
    key: *const LeanVrfKey,
    cache_out: *mut u8,
    capacity: usize,
) -> usize {
    if key.is_null() {
        return 0;
    }
    let key = unsafe { &*key };
    match catch_unwind(AssertUnwindSafe(|| key.key.cache_to_bytes())) {
        Ok(cache) => {
            if cache.len() <= capacity && !cache_out.is_null() {
                unsafe { std::ptr::copy_nonoverlapping(cache.as_ptr(), cache_out, cache.len()) };
            }
            cache.len()
        }
        Err(_) => 0,
    }
}

/// Writes the root of `key` to `root_out` (40 bytes).
///
/// # Safety
/// `key` must be a live key; `root_out` must have 40 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_key_root(key: *const LeanVrfKey, root_out: *mut u8) {
    if key.is_null() || root_out.is_null() {
        return;
    }
    let key = unsafe { &*key };
    unsafe { std::ptr::copy_nonoverlapping(key.root.as_ptr(), root_out, VRF_VALUE_LEN) };
}

/// Writes the proof of `slot`, its secret then the 32 siblings of its leaf
/// (1320 bytes), to `proof_out`. Returns 1 on success, 0 when `slot` is
/// outside the key's range.
///
/// # Safety
/// `key` must be a live key; `proof_out` must have 1320 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_proof(key: *const LeanVrfKey, slot: u32, proof_out: *mut u8) -> i32 {
    if key.is_null() || proof_out.is_null() {
        return 0;
    }
    let key = unsafe { &*key };
    match catch_unwind(AssertUnwindSafe(|| key.key.proof(slot))) {
        Ok(Some(proof)) => {
            unsafe {
                std::ptr::copy_nonoverlapping(proof.as_flattened().as_ptr(), proof_out, VRF_PROOF_SIZE)
            };
            1
        }
        _ => 0,
    }
}

/// Whether the 1320-byte `proof` reveals the secret of `slot` under the
/// 40-byte `root`: `is_valid_vrf_proof` of the PQ spec. Returns 1 if it does.
///
/// # Safety
/// `root` must be 40 readable bytes and `proof` 1320.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_verify(root: *const u8, slot: u64, proof: *const u8) -> i32 {
    if root.is_null() || proof.is_null() {
        return 0;
    }
    let root: &[u8; VRF_VALUE_LEN] = unsafe { &*(root as *const [u8; VRF_VALUE_LEN]) };
    let proof: &VrfProof = unsafe { &*(proof as *const VrfProof) };
    match catch_unwind(|| verify_vrf_proof(root, slot, proof)) {
        Ok(true) => 1,
        _ => 0,
    }
}

/// Frees a key from `leanvrf_key_gen_many` or `leanvrf_key_from_cache`. Null
/// is ignored.
///
/// # Safety
/// `key` must come from this library and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvrf_key_free(key: *mut LeanVrfKey) {
    if !key.is_null() {
        drop(unsafe { Box::from_raw(key) });
    }
}

// ----------------------------------------------------------------------------
// Aggregates

/// The thread count the prover pool started with, and whether it started.
static PROVER: OnceLock<(usize, bool)> = OnceLock::new();

/// Starts the prover pool with `threads` threads (0: one per physical core)
/// and builds the aggregation program, once per process: later calls say
/// whether it runs with that many threads.
fn prover_setup(threads: usize) -> bool {
    let (running, started) =
        *PROVER.get_or_init(|| (threads, catch_unwind(|| lean_vm::setup(threads)).is_ok()));
    started && running == threads
}

/// The prover as it runs, started with one thread per physical core if
/// `leanvm_setup` was not called.
fn prover_ready() -> bool {
    PROVER.get_or_init(|| (0, catch_unwind(|| lean_vm::setup(0)).is_ok())).1
}

/// Starts the prover and verifier of aggregates with `threads` threads (0:
/// one per physical core). Returns 1 when they run with that many threads, 0
/// when they could not be started or run with another number.
#[unsafe(no_mangle)]
pub extern "C" fn leanvm_setup(threads: usize) -> i32 {
    i32::from(prover_setup(threads))
}

/// The version of the proof system: proofs of another version do not verify.
#[unsafe(no_mangle)]
pub extern "C" fn leanvm_protocol_version() -> u32 {
    lean_vm::PROTOCOL_VERSION
}

/// The most children that one `leanvm_aggregate` call takes.
#[unsafe(no_mangle)]
pub extern "C" fn leanvm_max_children() -> usize {
    lean_vm::MAX_RECURSIONS
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn count(&mut self) -> Option<usize> {
        let bytes: [u8; 8] = self.take(8)?.try_into().ok()?;
        usize::try_from(u64::from_le_bytes(bytes)).ok()
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        let len = self.count()?;
        self.take(len)
    }
}

type RawXmss = (LeanXmssPublicKey, lean_xmss::Message, LeanXmssSignature);

fn read_aggregate_request(
    request: &[u8],
) -> Option<(Vec<(AggregateClaims, AggregateProof)>, Vec<RawXmss>)> {
    let mut reader = Reader(request);
    let mut children = Vec::new();
    for _ in 0..reader.count()? {
        let claims = AggregateClaims::from_bytes(reader.bytes()?)?;
        let proof = AggregateProof::from_bytes(reader.bytes()?)?;
        children.push((claims, proof));
    }
    let mut raw = Vec::new();
    for _ in 0..reader.count()? {
        let public_key: &[u8; PUB_KEY_SIZE] = reader.take(PUB_KEY_SIZE)?.try_into().ok()?;
        let message: lean_xmss::Message = reader.take(MESSAGE_LEN)?.try_into().ok()?;
        let signature: &[u8; SIG_SIZE] = reader.take(SIG_SIZE)?.try_into().ok()?;
        raw.push((
            LeanXmssPublicKey::from_bytes(public_key),
            message,
            LeanXmssSignature::from_bytes(signature),
        ));
    }
    reader.0.is_empty().then_some((children, raw))
}

fn aggregate(request: &[u8], expected_claims: &[u8], log_inv_rate: usize) -> Result<Vec<u8>, String> {
    if !(lean_vm::MIN_LOG_INV_RATE..=lean_vm::MAX_LOG_INV_RATE).contains(&log_inv_rate) {
        return Err("proof rate out of range".into());
    }
    if !prover_ready() {
        return Err("the prover could not be started".into());
    }
    let (children, raw) =
        read_aggregate_request(request).ok_or("malformed request, claims or child proof")?;
    let (claims, proof) =
        lean_vm::aggregate(&children, raw, vec![], None, OutputClaims::All, log_inv_rate)
            .map_err(|error| error.to_string())?;
    if claims.to_bytes() != expected_claims {
        return Err(format!(
            "proved {} claims, which are not the claims asked for",
            claims.num_signature_claims()
        ));
    }
    Ok(proof.to_bytes())
}

/// Proves signatures and child aggregates together as one aggregate. The
/// call takes seconds, during which the prover works on its own threads; a
/// second call waits for the first.
///
/// `request` is, with every count and length as 8 little-endian bytes: the
/// number of children and, per child, the length and bytes of its claims and
/// the length and bytes of its proof; then the number of signatures and, per
/// signature, the public key (40 bytes), the message (40) and the signature
/// (2264). Claims are in the encoding of `leanvm_verify`. The proof has to
/// prove exactly `expected_claims`.
///
/// Returns 1 with the proof in `out`, or 0 with the reason as text. Free
/// `out` with `leanvm_free`.
///
/// # Safety
/// `request` and `expected_claims` must be readable for their lengths, and
/// `out` and `out_len` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvm_aggregate(
    request: *const u8,
    request_len: usize,
    expected_claims: *const u8,
    expected_claims_len: usize,
    log_inv_rate: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    if request.is_null() || expected_claims.is_null() || out.is_null() || out_len.is_null() {
        return 0;
    }
    let request = unsafe { std::slice::from_raw_parts(request, request_len) };
    let expected_claims =
        unsafe { std::slice::from_raw_parts(expected_claims, expected_claims_len) };
    let result = catch_unwind(|| aggregate(request, expected_claims, usize::from(log_inv_rate)))
        .unwrap_or_else(|_| Err("the prover panicked".into()));
    let (status, bytes) = match result {
        Ok(proof) => (1, proof),
        Err(reason) => (0, reason.into_bytes()),
    };
    let bytes = bytes.into_boxed_slice();
    unsafe {
        *out_len = bytes.len();
        *out = Box::into_raw(bytes) as *mut u8;
    }
    status
}

/// Frees a buffer from `leanvm_aggregate`. Null is ignored.
///
/// # Safety
/// `data` and `len` must come from `leanvm_aggregate` and not be used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvm_free(data: *mut u8, len: usize) {
    if !data.is_null() {
        drop(unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, len)) });
    }
}

/// Whether `proof` proves exactly `claims`: the number of leanXMSS claims as
/// 8 little-endian bytes, each claim as a public key (40 bytes) and a message
/// (40), strictly sorted, then 9 zero bytes (no leanSPHINCS claims, no data
/// commitment). Returns 1 if it does, 0 if not, -1 when that cannot be told.
///
/// # Safety
/// `claims` and `proof` must be readable for their lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanvm_verify(
    claims: *const u8,
    claims_len: usize,
    proof: *const u8,
    proof_len: usize,
) -> i32 {
    if claims.is_null() || proof.is_null() {
        return 0;
    }
    let claims = unsafe { std::slice::from_raw_parts(claims, claims_len) };
    let proof = unsafe { std::slice::from_raw_parts(proof, proof_len) };
    match catch_unwind(|| {
        if !prover_ready() {
            return -1;
        }
        let Some(claims) = AggregateClaims::from_bytes(claims) else {
            return 0;
        };
        i32::from(AggregateProof::from_bytes(proof).is_some_and(|proof| proof.verify(&claims)))
    }) {
        Ok(verdict) => verdict,
        Err(_) => -1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A small range, so that the tests hash few one-time keys.
    const FIRST: u32 = 1000;
    const LAST: u32 = 1000 + 2047;

    fn key_gen(seed: &[u8; 32]) -> (*mut LeanXmssKey, [u8; PUB_KEY_SIZE]) {
        let mut pubkey = [0u8; PUB_KEY_SIZE];
        let key = unsafe { leanxmss_key_gen(seed.as_ptr(), FIRST, LAST, pubkey.as_mut_ptr()) };
        assert!(!key.is_null());
        (key, pubkey)
    }

    fn cache(key: *const LeanXmssKey) -> Vec<u8> {
        let len = unsafe { leanxmss_key_cache(key, std::ptr::null_mut(), 0) };
        let mut out = vec![0u8; len];
        assert_eq!(unsafe { leanxmss_key_cache(key, out.as_mut_ptr(), len) }, len);
        out
    }

    fn sign(key: *const LeanXmssKey, message: &[u8; MESSAGE_LEN], leaf_index: u32) -> Vec<u8> {
        let mut signature = vec![0u8; SIG_SIZE];
        assert_eq!(
            unsafe { leanxmss_sign(key, message.as_ptr(), leaf_index, signature.as_mut_ptr()) },
            1
        );
        signature
    }

    #[test]
    fn sign_and_verify_inside_the_range_only() {
        let (key, pubkey) = key_gen(&[1; 32]);
        let message = [2u8; MESSAGE_LEN];
        let signature = sign(key, &message, FIRST + 5);
        // The leaf index leads the signature, little-endian
        assert_eq!(signature[..4], (FIRST + 5).to_le_bytes());
        assert_eq!(
            unsafe { leanxmss_verify(pubkey.as_ptr(), message.as_ptr(), signature.as_ptr()) },
            1
        );
        assert_eq!(
            unsafe {
                leanxmss_verify(pubkey.as_ptr(), [3u8; MESSAGE_LEN].as_ptr(), signature.as_ptr())
            },
            0
        );
        let mut out = vec![0u8; SIG_SIZE];
        for outside in [FIRST - 1, LAST + 1] {
            assert_eq!(
                unsafe { leanxmss_sign(key, message.as_ptr(), outside, out.as_mut_ptr()) },
                0
            );
        }
        let (mut first, mut last) = (0, 0);
        unsafe { leanxmss_key_leaves(key, &mut first, &mut last) };
        assert_eq!((first, last), (FIRST, LAST));
        unsafe { leanxmss_key_free(key) };
    }

    #[test]
    fn public_param_is_the_end_of_the_public_key() {
        let seed = [4u8; 32];
        let (key, pubkey) = key_gen(&seed);
        let mut param = [0u8; PUBLIC_PARAM_LEN];
        assert_eq!(
            unsafe { leanxmss_public_param(seed.as_ptr(), FIRST, LAST, param.as_mut_ptr()) },
            1
        );
        assert_eq!(param, pubkey[PUB_KEY_SIZE - PUBLIC_PARAM_LEN..]);
        // Another range is another key
        let mut other = [0u8; PUBLIC_PARAM_LEN];
        assert_eq!(
            unsafe { leanxmss_public_param(seed.as_ptr(), FIRST, LAST + 1, other.as_mut_ptr()) },
            1
        );
        assert_ne!(param, other);
        assert_eq!(
            unsafe { leanxmss_public_param(seed.as_ptr(), LAST, FIRST, other.as_mut_ptr()) },
            0
        );
        unsafe { leanxmss_key_free(key) };
    }

    #[test]
    fn many_keys_are_the_keys_of_one() {
        let seeds: Vec<u8> = (0..3u8).flat_map(|i| [i + 20; 32]).collect();
        let mut pubkeys = vec![0u8; PUB_KEY_SIZE * 3];
        let mut keys = [std::ptr::null_mut(); 3];
        assert_eq!(
            unsafe {
                leanxmss_key_gen_many(
                    seeds.as_ptr(),
                    3,
                    FIRST,
                    LAST,
                    2,
                    pubkeys.as_mut_ptr(),
                    keys.as_mut_ptr(),
                )
            },
            3
        );
        for (i, seed) in seeds.chunks(32).enumerate() {
            let (key, pubkey) = key_gen(seed.try_into().unwrap());
            assert_eq!(pubkeys[PUB_KEY_SIZE * i..PUB_KEY_SIZE * (i + 1)], pubkey);
            unsafe { leanxmss_key_free(key) };
            unsafe { leanxmss_key_free(keys[i]) };
        }
    }

    #[test]
    fn key_loads_from_its_cache_only() {
        let seed = [5u8; 32];
        let (key, pubkey) = key_gen(&seed);
        let bytes = cache(key);
        // The range, then the cached level
        assert_eq!(bytes[..8], [FIRST.to_le_bytes(), LAST.to_le_bytes()].concat());

        let load = |seed: &[u8; 32], pubkey: &[u8; PUB_KEY_SIZE], bytes: &[u8]| unsafe {
            leanxmss_key_from_cache(seed.as_ptr(), pubkey.as_ptr(), bytes.as_ptr(), bytes.len())
        };
        let loaded = load(&seed, &pubkey, &bytes);
        assert!(!loaded.is_null());
        let mut loaded_pubkey = [0u8; PUB_KEY_SIZE];
        unsafe { leanxmss_key_public_key(loaded, loaded_pubkey.as_mut_ptr()) };
        assert_eq!(loaded_pubkey, pubkey);
        let message = [6u8; MESSAGE_LEN];
        for leaf_index in [FIRST, FIRST + 1500, LAST] {
            assert_eq!(sign(loaded, &message, leaf_index), sign(key, &message, leaf_index));
        }
        assert_eq!(cache(loaded), bytes);

        let mut tampered = bytes.clone();
        tampered[0] ^= 1;
        assert!(load(&seed, &pubkey, &tampered).is_null());
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(load(&seed, &pubkey, &tampered).is_null());
        assert!(load(&seed, &pubkey, &bytes[..bytes.len() - 1]).is_null());
        assert!(load(&[7; 32], &pubkey, &bytes).is_null());
        let mut other = pubkey;
        other[0] ^= 1;
        assert!(load(&seed, &other, &bytes).is_null());

        unsafe { leanxmss_key_free(loaded) };
        unsafe { leanxmss_key_free(key) };
    }

    fn vrf_keys(seeds: &[u8], first: u32, last: u32) -> (Vec<*mut LeanVrfKey>, Vec<u8>) {
        let count = seeds.len() / 32;
        let mut roots = vec![0u8; VRF_VALUE_LEN * count];
        let mut keys = vec![std::ptr::null_mut(); count];
        assert_eq!(
            unsafe {
                leanvrf_key_gen_many(
                    seeds.as_ptr(),
                    count,
                    first,
                    last,
                    0,
                    roots.as_mut_ptr(),
                    keys.as_mut_ptr(),
                )
            },
            count
        );
        (keys, roots)
    }

    fn vrf_proof(key: *const LeanVrfKey, slot: u32) -> Option<Vec<u8>> {
        let mut proof = vec![0u8; VRF_PROOF_SIZE];
        (unsafe { leanvrf_proof(key, slot, proof.as_mut_ptr()) } == 1).then_some(proof)
    }

    /// The test vector of Lighthouse's orb-devnet-0 VRF tree (leanVM
    /// bindings-v0.24.0-beta.1, whose keys 0.24.0 keeps): seed `[9; 32]` over
    /// the slots `0..=1023`.
    #[test]
    fn vrf_root_of_the_shared_test_vector() {
        let (keys, roots) = vrf_keys(&[9u8; 32], 0, 1023);
        let mut root = [0u8; VRF_VALUE_LEN];
        unsafe { leanvrf_key_root(keys[0], root.as_mut_ptr()) };
        assert_eq!(root[..], roots[..]);
        let expected = "0f698fdb8356588072fd0dbb0b78dbb07a48ed3e1d338a4fd70aa01a7c30f2452663a997808be731";
        let hex: String = root.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, expected);
        unsafe { leanvrf_key_free(keys[0]) };
    }

    #[test]
    fn vrf_proofs_verify_under_their_root_and_slot_only() {
        let (keys, roots) = vrf_keys(&[11u8; 32], 4096, 4096 + 4095);
        let root = &roots[..VRF_VALUE_LEN];
        let proof = vrf_proof(keys[0], 5000).unwrap();
        let verify = |root: &[u8], slot: u64, proof: &[u8]| unsafe {
            leanvrf_verify(root.as_ptr(), slot, proof.as_ptr())
        };
        assert_eq!(verify(root, 5000, &proof), 1);
        assert_eq!(verify(root, 5001, &proof), 0);
        // The leaf commits to all 64 bits of the slot
        assert_eq!(verify(root, 5000 + (1 << 32), &proof), 0);
        let mut tampered = proof.clone();
        tampered[0] ^= 1;
        assert_eq!(verify(root, 5000, &tampered), 0);
        assert!(vrf_proof(keys[0], 4095).is_none());
        assert!(vrf_proof(keys[0], 4096 + 4096).is_none());
        unsafe { leanvrf_key_free(keys[0]) };
    }

    #[test]
    fn vrf_key_loads_from_its_cache_only() {
        let seed = [12u8; 32];
        let (keys, roots) = vrf_keys(&seed, 0, 2047);
        let root: [u8; VRF_VALUE_LEN] = roots[..].try_into().unwrap();
        let len = unsafe { leanvrf_key_cache(keys[0], std::ptr::null_mut(), 0) };
        let mut bytes = vec![0u8; len];
        assert_eq!(unsafe { leanvrf_key_cache(keys[0], bytes.as_mut_ptr(), len) }, len);
        assert_eq!(bytes[..8], [0u32.to_le_bytes(), 2047u32.to_le_bytes()].concat());

        let load = |seed: &[u8; 32], root: &[u8; VRF_VALUE_LEN], bytes: &[u8]| unsafe {
            leanvrf_key_from_cache(seed.as_ptr(), root.as_ptr(), bytes.as_ptr(), bytes.len())
        };
        let loaded = load(&seed, &root, &bytes);
        assert!(!loaded.is_null());
        for slot in [0, 777, 2047] {
            assert_eq!(vrf_proof(loaded, slot), vrf_proof(keys[0], slot));
        }
        let mut tampered = bytes.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(load(&seed, &root, &tampered).is_null());
        assert!(load(&[13; 32], &root, &bytes).is_null());
        assert!(load(&seed, &root, &bytes[..bytes.len() - 1]).is_null());
        unsafe { leanvrf_key_free(loaded) };
        unsafe { leanvrf_key_free(keys[0]) };
    }

    fn claims(claims: &[([u8; PUB_KEY_SIZE], [u8; MESSAGE_LEN])]) -> Vec<u8> {
        let mut sorted = claims.to_vec();
        sorted.sort_unstable();
        let mut out = (sorted.len() as u64).to_le_bytes().to_vec();
        for (pubkey, message) in sorted {
            out.extend_from_slice(&pubkey);
            out.extend_from_slice(&message);
        }
        out.extend_from_slice(&[0u8; 9]);
        out
    }

    fn run_aggregate(request: &[u8], expected: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = std::ptr::null_mut();
        let mut out_len = 0usize;
        let status = unsafe {
            leanvm_aggregate(
                request.as_ptr(),
                request.len(),
                expected.as_ptr(),
                expected.len(),
                2,
                &mut out,
                &mut out_len,
            )
        };
        let bytes = unsafe { std::slice::from_raw_parts(out, out_len) }.to_vec();
        unsafe { leanvm_free(out, out_len) };
        if status == 1 { Ok(bytes) } else { Err(String::from_utf8(bytes).unwrap()) }
    }

    fn verify(claims: &[u8], proof: &[u8]) -> i32 {
        unsafe { leanvm_verify(claims.as_ptr(), claims.len(), proof.as_ptr(), proof.len()) }
    }

    #[test]
    fn aggregates_are_proven_merged_and_verified() {
        assert_eq!(leanvm_setup(0), 1);
        assert_eq!(leanvm_setup(0), 1);
        assert_eq!(leanvm_setup(1), 0);
        assert_eq!(leanvm_max_children(), lean_vm::MAX_RECURSIONS);

        let (key, pubkey) = key_gen(&[10; 32]);
        let mut children = Vec::new();
        for message in [[1u8; MESSAGE_LEN], [2u8; MESSAGE_LEN]] {
            let signature = sign(key, &message, FIRST + 1);
            let mut request = 0u64.to_le_bytes().to_vec();
            request.extend_from_slice(&1u64.to_le_bytes());
            request.extend_from_slice(&pubkey);
            request.extend_from_slice(&message);
            request.extend_from_slice(&signature);
            let expected = claims(&[(pubkey, message)]);
            let proof = run_aggregate(&request, &expected).unwrap();
            assert_eq!(verify(&expected, &proof), 1);
            assert_eq!(verify(&claims(&[(pubkey, [3; MESSAGE_LEN])]), &proof), 0);
            // Other claims than those the signatures give
            assert!(run_aggregate(&request, &claims(&[(pubkey, [3; MESSAGE_LEN])])).is_err());
            children.push((expected, proof));
        }

        let mut request = 2u64.to_le_bytes().to_vec();
        for (claims, proof) in &children {
            request.extend_from_slice(&(claims.len() as u64).to_le_bytes());
            request.extend_from_slice(claims);
            request.extend_from_slice(&(proof.len() as u64).to_le_bytes());
            request.extend_from_slice(proof);
        }
        request.extend_from_slice(&0u64.to_le_bytes());
        let both = claims(&[(pubkey, [1; MESSAGE_LEN]), (pubkey, [2; MESSAGE_LEN])]);
        let merged = run_aggregate(&request, &both).unwrap();
        assert_eq!(verify(&both, &merged), 1);
        assert_eq!(verify(&children[0].0, &merged), 0);
        assert_eq!(verify(&both, &[0xff; 64]), 0);
        assert_eq!(verify(&both[..both.len() - 1], &merged), 0);

        assert!(run_aggregate(&request[..request.len() - 1], &both).is_err());
        assert!(run_aggregate(&[], &both).is_err());
        unsafe { leanxmss_key_free(key) };
    }
}
