// beacon_chain
// Copyright (c) 2026 Status Research & Development GmbH
// Licensed and distributed under either of
//   * MIT license (license terms in the root directory or at https://opensource.org/licenses/MIT).
//   * Apache v2 license (license terms in the root directory or at https://www.apache.org/licenses/LICENSE-2.0).
// at your option. This file may not be copied, modified, or distributed except according to those terms.

//! C ABI over `eth-xmss-vrf` for nimbus-eth2: leanXMSS signatures
//! (`eth_xmss_vrf::xmss`) and the leanVRF tree (`eth_xmss_vrf::vrf`).
//!
//! All functions are panic-safe: a panic inside the library is reported as a
//! failure instead of unwinding into the caller.
//!
//! Keys of both kinds are built over a range of leaf indices (leanXMSS) or of
//! slots (leanVRF), both ends included: a key pruned to a range is another key
//! than the full one, with another public key or root. The range of a leanXMSS
//! key is `0..=2^b - 1`. The cache of a key starts with its range.
//!
//! The transport of the measurement events of the node is in `otlp`.

pub mod otlp;

use eth_xmss_vrf::vrf::{self, PROOF_LEN, TREE_DEPTH, VALUE_LEN};
use eth_xmss_vrf::xmss::{
    self, LOG_LIFETIME, MESSAGE_LEN, PUBLIC_KEY_LEN, SEED_LEN, SIGNATURE_LEN,
};
use eth_xmss_vrf::KeygenOptions;
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, Update, XofReader};
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};

const PUB_KEY_SIZE: usize = PUBLIC_KEY_LEN;
const SIG_SIZE: usize = SIGNATURE_LEN;
const PUBLIC_PARAM_LEN: usize = 20;
const VRF_VALUE_LEN: usize = VALUE_LEN;

// The sizes of the C ABI, as `beacon_chain/spec/xmss.nim` declares them
const _: () = assert!(PUB_KEY_SIZE == 40);
const _: () = assert!(SIG_SIZE == 2264);
const _: () = assert!(SEED_LEN == 32);
const _: () = assert!(MESSAGE_LEN == 40);
const _: () = assert!(LOG_LIFETIME == 32);
const _: () = assert!(VRF_VALUE_LEN == 40);
const _: () = assert!(PROOF_LEN == VRF_VALUE_LEN * (TREE_DEPTH + 1));

/// Byte size of a VRF proof: the slot's secret, then its leaf's 32 siblings.
const VRF_PROOF_SIZE: usize = PROOF_LEN;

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

/// `b` of the leaf range `first..=last` of a leanXMSS key, `0..=2^b - 1`;
/// `None` for another range.
fn log_lifetime(first: u32, last: u32) -> Option<u32> {
    let count = u64::from(last) + 1;
    (first == 0 && count.is_power_of_two()).then(|| count.trailing_zeros())
}

/// A key is built on the thread that asks for it: many keys are built side by
/// side, each on one thread.
fn one_thread() -> KeygenOptions<'static> {
    KeygenOptions::new().with_threads(NonZeroUsize::MIN)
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

/// Leaves below one node of the cached level of the tree. Signing hashes the
/// subtree of its leaf, a few tenths of a second, and keeps it for the next
/// leaves.
const SUBTREE_LOG: u32 = 13;

/// How many leaves before the end of a subtree the next one is hashed.
const PREPARE_AHEAD: u32 = 1024;

/// Opaque expanded secret key over a range of leaf indices.
pub struct LeanXmssKey {
    key: Arc<xmss::SecretKey>,
    public_key: [u8; PUB_KEY_SIZE],
    /// The last subtree that was asked to be hashed ahead
    prepared: AtomicU32,
}

impl LeanXmssKey {
    fn new(key: xmss::SecretKey) -> Self {
        let public_key = key.public_key().to_bytes();
        Self { key: Arc::new(key), public_key, prepared: AtomicU32::new(u32::MAX) }
    }

    /// Has the subtree of `leaf_index` hashed in the background, once.
    fn prepare(&self, leaf_index: u32) {
        let subtree = leaf_index >> SUBTREE_LOG;
        if self.key.leaf_indices().contains(&leaf_index)
            && self.prepared.swap(subtree, Ordering::Relaxed) != subtree
        {
            prepare_in_background(Arc::clone(&self.key), leaf_index);
        }
    }
}

type PrepareJob = (Arc<xmss::SecretKey>, u32);

/// Queues the hashing of a subtree for a few threads that are started with
/// the first one. Signing does not depend on it: it hashes what is missing.
fn prepare_in_background(key: Arc<xmss::SecretKey>, leaf_index: u32) {
    static QUEUE: OnceLock<Mutex<mpsc::Sender<PrepareJob>>> = OnceLock::new();
    let queue = QUEUE.get_or_init(|| {
        let (sender, receiver) = mpsc::channel::<PrepareJob>();
        let receiver = Arc::new(Mutex::new(receiver));
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        for _ in 0..(cores / 2).max(1) {
            let receiver = Arc::clone(&receiver);
            // Without the thread, the subtrees are hashed when signing
            let _ = std::thread::Builder::new().name("xmss-prepare".into()).spawn(move || {
                loop {
                    let job = receiver.lock().map(|receiver| receiver.recv());
                    let Ok(Ok((key, leaf_index))) = job else { break };
                    let _ = catch_unwind(AssertUnwindSafe(|| key.prepare_subtree(leaf_index)));
                }
            });
        }
        Mutex::new(sender)
    });
    if let Ok(sender) = queue.lock() {
        let _ = sender.send((key, leaf_index));
    }
}

/// The public parameter of the key of `seed` over the leaves `0..=last`, the
/// start of `SHAKE256("leanXMSS" | 0^4 | BE32(0) | BE32(last) | ADRSc(KEYS) |
/// seed)`, which the library does not give without the tree.
fn public_param(seed: &[u8; SEED_LEN], last: u32) -> [u8; PUBLIC_PARAM_LEN] {
    const ADRS_KEYS: u8 = 9;
    let mut adrs = [0u8; 22];
    adrs[9] = ADRS_KEYS;
    let mut hasher = Shake256::default();
    hasher.update(b"leanXMSS");
    hasher.update(&[0u8; 8]);
    hasher.update(&last.to_be_bytes());
    hasher.update(&adrs);
    hasher.update(seed);
    let mut out = [0u8; PUBLIC_PARAM_LEN];
    hasher.finalize_xof().read(&mut out);
    out
}

/// The key of `seed` from its cache, if it is that of `public_key`.
fn xmss_from_cache(
    seed: &[u8; SEED_LEN],
    public_key: &[u8; PUB_KEY_SIZE],
    cache: &[u8],
) -> Option<LeanXmssKey> {
    let public_key = xmss::PublicKey::from_bytes(public_key).ok()?;
    xmss::SecretKey::from_cache_bytes(seed, &public_key, cache).ok().map(LeanXmssKey::new)
}

/// Generates the key of `seed` over the leaf indices `first..=last`, writing
/// its public key to `pubkey_out`. Hashes every one-time key of the range.
/// Returns null on failure or for a range that is not `0..=2^b - 1`. Free with `leanxmss_key_free`.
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
    let (seed, Some(lifetime)) = (unsafe { seed_at(seed, 0) }, log_lifetime(first, last)) else {
        return std::ptr::null_mut();
    };
    match catch_unwind(|| xmss::SecretKey::from_seed(&seed, lifetime)) {
        Ok(Ok(key)) => {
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
    let lifetime = log_lifetime(first, last);
    let keys = run_many(count, threads, |i| {
        xmss::SecretKey::from_seed_with_options(&seeds[i], lifetime?, one_thread())
            .ok()
            .map(LeanXmssKey::new)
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
/// indices `first..=last`, the first half of its public key, to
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
    let (seed, Some(_)) = (unsafe { seed_at(seed, 0) }, log_lifetime(first, last)) else {
        return 0;
    };
    match catch_unwind(|| public_param(&seed, last)) {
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
    match catch_unwind(|| xmss_from_cache(&seed, public_key, cache)) {
        Ok(Some(key)) => Box::into_raw(Box::new(key)),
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
    let keys = run_many(count, threads, |i| xmss_from_cache(&seeds[i], &pubkeys[i], caches[i]?));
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

/// Has what signing at `leaf_index` and the leaves after it needs hashed in the
/// background. Without it, the first signature of a key takes a few tenths of
/// a second longer. Ignored when `leaf_index` is outside the key's range.
///
/// # Safety
/// `key` must be a live key; it may be freed while the work goes on.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn leanxmss_key_prepare(key: *const LeanXmssKey, leaf_index: u32) {
    if !key.is_null() {
        unsafe { &*key }.prepare(leaf_index);
    }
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
    let message: [u8; MESSAGE_LEN] = unsafe { *(message as *const [u8; MESSAGE_LEN]) };
    match catch_unwind(AssertUnwindSafe(|| {
        key.key.sign(&message, leaf_index).map(|signature| signature.to_bytes())
    })) {
        Ok(Ok(signature)) => {
            unsafe { std::ptr::copy_nonoverlapping(signature.as_ptr(), signature_out, SIG_SIZE) };
            if let Some(ahead) = leaf_index.checked_add(PREPARE_AHEAD)
                && ahead >> SUBTREE_LOG != leaf_index >> SUBTREE_LOG
            {
                key.prepare(ahead);
            }
            1
        }
        _ => 0,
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
    match catch_unwind(|| xmss::verify_bytes(pubkey, message, signature).is_ok()) {
        Ok(true) => 1,
        _ => 0,
    }
}

// ----------------------------------------------------------------------------
// leanVRF

/// Opaque VRF key: a seed, its range of slots and one cached layer of its tree.
pub struct LeanVrfKey {
    key: vrf::SecretKey,
    root: [u8; VRF_VALUE_LEN],
}

impl LeanVrfKey {
    fn new(key: vrf::SecretKey) -> Self {
        let root = key.public_key().to_bytes();
        Self { key, root }
    }
}

/// The VRF key of `seed` from its cache, if its root is `root`.
fn vrf_from_cache(
    seed: &[u8; SEED_LEN],
    root: &[u8; VRF_VALUE_LEN],
    cache: &[u8],
) -> Option<LeanVrfKey> {
    let root = vrf::PublicKey::from_bytes(root).ok()?;
    vrf::SecretKey::from_cache_bytes(seed, &root, cache).ok().map(LeanVrfKey::new)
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
        vrf::SecretKey::from_seed_with_options(&seeds[i], slots.clone()?, one_thread())
            .ok()
            .map(LeanVrfKey::new)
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
    match catch_unwind(|| vrf_from_cache(&seed, root, cache)) {
        Ok(Some(key)) => Box::into_raw(Box::new(key)),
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
    let keys = run_many(count, threads, |i| vrf_from_cache(&seeds[i], &roots[i], caches[i]?));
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
    match catch_unwind(AssertUnwindSafe(|| key.key.prove(slot).map(|p| p.to_bytes()))) {
        Ok(Ok(proof)) => {
            unsafe { std::ptr::copy_nonoverlapping(proof.as_ptr(), proof_out, VRF_PROOF_SIZE) };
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
    let proof: &[u8; VRF_PROOF_SIZE] = unsafe { &*(proof as *const [u8; VRF_PROOF_SIZE]) };
    match catch_unwind(|| vrf::verify_bytes(root, slot, proof).is_ok()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A small range, so that the tests hash few one-time keys.
    const FIRST: u32 = 0;
    const LAST: u32 = 2047;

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
        // The leaf index leads the signature, big-endian
        assert_eq!(signature[..4], (FIRST + 5).to_be_bytes());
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
        assert_eq!(
            unsafe { leanxmss_sign(key, message.as_ptr(), LAST + 1, out.as_mut_ptr()) },
            0
        );
        let (mut first, mut last) = (0, 0);
        unsafe { leanxmss_key_leaves(key, &mut first, &mut last) };
        assert_eq!((first, last), (FIRST, LAST));
        unsafe { leanxmss_key_free(key) };
    }

    #[test]
    fn public_param_is_the_start_of_the_public_key() {
        let seed = [4u8; 32];
        let (key, pubkey) = key_gen(&seed);
        let mut param = [0u8; PUBLIC_PARAM_LEN];
        assert_eq!(
            unsafe { leanxmss_public_param(seed.as_ptr(), FIRST, LAST, param.as_mut_ptr()) },
            1
        );
        assert_eq!(param, pubkey[..PUBLIC_PARAM_LEN]);
        // Another range is another key
        let mut other = [0u8; PUBLIC_PARAM_LEN];
        assert_eq!(
            unsafe { leanxmss_public_param(seed.as_ptr(), FIRST, 2 * LAST + 1, other.as_mut_ptr()) },
            1
        );
        assert_ne!(param, other);
        assert_eq!(
            unsafe { leanxmss_public_param(seed.as_ptr(), FIRST, LAST - 1, other.as_mut_ptr()) },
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
}
