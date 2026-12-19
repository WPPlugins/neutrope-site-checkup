<?php
/** Offline signed reference imports and bounded cache. @package Neutrope\WPCompatibilityMonitor */
if ( ! defined( 'ABSPATH' ) ) { exit; }

/** Explicitly invoked only; no hooks, HTTP, credentials or automatic trust. */
class NWPCM_Reference_Cache {
	const MAX_INPUT = 1048576;
	const MAX_STATE = 2097152;
	const MAX_TTL = 86400;
	const SIGNING_CONTEXT = "NWPCM-REFERENCE-V1\0";
	private $directory;
	private $keys;
	private $ttl;
	private $storage_key;
	private $storage_scope;
	private $directory_missing;
	const STORAGE_MAGIC = "NWPCM-SEALED-1\0";

	public function __construct( $directory, array $pinned_keys, $ttl = 86400, $storage_key = null, $storage_scope = '' ) {
		$this->directory = self::local_path( $directory ) && ! is_link( $directory ) ? realpath( $directory ) : false;
		$this->directory_missing = self::local_path( $directory ) && ! is_link( $directory ) && ! file_exists( $directory );
		if ( null !== $storage_key && ( ! is_string( $storage_key ) || 32 !== strlen( $storage_key ) || '' === $storage_scope ) ) {
			throw new InvalidArgumentException( 'invalid_storage_key' );
		}
		$this->storage_key = $storage_key;
		$this->storage_scope = $storage_scope;
		$this->keys = $pinned_keys;
		$this->ttl = is_int( $ttl ) && $ttl > 0 && $ttl <= self::MAX_TTL ? $ttl : 0;
	}

	private static function local_path( $path ) {
		return is_string( $path ) && '' !== $path && false === strpos( $path, '://' ) && false === strpos( $path, "\0" ) && 0 !== strpos( str_replace( '\\', '/', $path ), '//' );
	}

	/** Local reads are bounded before JSON decoding; never execute uploaded PHP. */
	public static function read_local( $path, $maximum ) {
		if ( ! is_int( $maximum ) || $maximum < 1 || $maximum > self::MAX_STATE ) { throw new RuntimeException( 'size_limit' ); }
		if ( ! self::local_path( $path ) || is_link( $path ) || ! is_file( $path ) ) { throw new RuntimeException( 'invalid_path' ); }
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Bound local reads before decoding; WP_Filesystem reads entire files.
		$handle = @fopen( $path, 'rb' );
		if ( false === $handle ) { throw new RuntimeException( 'read_failed' ); }
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the bounded local stream even on failure.
		try { $bytes = stream_get_contents( $handle, $maximum + 1 ); } finally { fclose( $handle ); }
		if ( false === $bytes || strlen( $bytes ) > $maximum ) { throw new RuntimeException( 'size_limit' ); }
		return $bytes;
	}

	private static function decode( $json ) {
		$data = json_decode( $json, true, 32, JSON_THROW_ON_ERROR );
		NWPCM_Wordfence_Fixture_Source::unique_keys( $json );
		if ( ! is_array( $data ) ) { throw new RuntimeException( 'invalid_json' ); }
		return $data;
	}

	private static function only_fields( array $data, array $fields ) {
		return empty( array_diff( array_keys( $data ), $fields ) );
	}

	private function verified( $envelope, $now, $check_expiry = true ) {
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) ) { throw new RuntimeException( 'crypto_unavailable' ); }
		if ( ! is_string( $envelope ) || strlen( $envelope ) > self::MAX_INPUT || ! is_int( $now ) || $now < 0 ) { throw new RuntimeException( 'invalid_input' ); }
		$outer = self::decode( $envelope );
		if ( ! self::only_fields( $outer, array( 'format', 'key_id', 'payload', 'signature' ) ) ) { throw new RuntimeException( 'invalid_metadata' ); }
		if ( ! isset( $outer['format'], $outer['key_id'], $outer['payload'], $outer['signature'] ) || 1 !== $outer['format'] || ! is_string( $outer['key_id'] )
			|| ! preg_match( '/^[A-Za-z0-9-]{1,80}$/D', $outer['key_id'] ) || ! isset( $this->keys[ $outer['key_id'] ] ) || ! is_string( $outer['payload'] ) || ! is_string( $outer['signature'] ) ) { throw new RuntimeException( 'untrusted_signer' ); }
		$key = is_string( $this->keys[ $outer['key_id'] ] ) ? base64_decode( $this->keys[ $outer['key_id'] ], true ) : false;
		$payload = base64_decode( $outer['payload'], true ); $signature = base64_decode( $outer['signature'], true );
		if ( false === $key || 32 !== strlen( $key ) || false === $signature || 64 !== strlen( $signature ) || false === $payload
			|| ! sodium_crypto_sign_verify_detached( $signature, self::SIGNING_CONTEXT . $payload, $key ) ) { throw new RuntimeException( 'signature_failed' ); }
		$data = self::decode( $payload );
		if ( ! self::only_fields( $data, array( 'schema', 'sequence', 'issued_at', 'expires_at', 'references', 'bindings', 'data_kind' ) ) ) { throw new RuntimeException( 'invalid_metadata' ); }
		if ( array_key_exists( 'data_kind', $data ) && ! in_array( $data['data_kind'], array( 'synthetic', 'reference' ), true ) ) { throw new RuntimeException( 'invalid_metadata' ); }
		if ( ! isset( $data['schema'], $data['sequence'], $data['issued_at'], $data['expires_at'], $data['references'], $data['bindings'] ) || 1 !== $data['schema']
			|| ! is_int( $data['sequence'] ) || $data['sequence'] < 1 || ! is_int( $data['issued_at'] ) || ! is_int( $data['expires_at'] )
			|| $data['issued_at'] < 0 || $data['issued_at'] > $now || $data['expires_at'] <= $data['issued_at'] || $data['expires_at'] - $data['issued_at'] > self::MAX_TTL ) { throw new RuntimeException( 'invalid_metadata' ); }
		if ( $check_expiry && $now >= $data['expires_at'] ) { throw new RuntimeException( 'expired' ); }
		if ( ! is_array( $data['references'] ) || empty( $data['references'] ) || count( $data['references'] ) > 1000 || ! is_array( $data['bindings'] ) || count( $data['bindings'] ) > 1000 ) { throw new RuntimeException( 'invalid_catalog' ); }
		$seen = array();
		foreach ( $data['references'] as $reference ) {
			if ( ! is_array( $reference ) || ! isset( $reference['type'], $reference['slug'], $reference['origin'], $reference['version'], $reference['fingerprint'], $reference['reference_id'] )
				|| ! self::product( $reference ) || ! NWPCM_Advisory_Version::supported( $reference['version'] )
				|| ! is_string( $reference['fingerprint'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $reference['fingerprint'] )
				|| ! is_string( $reference['reference_id'] ) || ! preg_match( '/^[A-Za-z0-9-]{1,100}$/D', $reference['reference_id'] ) ) { throw new RuntimeException( 'invalid_catalog' ); }
			if ( ! self::only_fields( $reference, array( 'type', 'slug', 'origin', 'version', 'fingerprint', 'reference_id' ) ) ) { throw new RuntimeException( 'invalid_catalog' ); }
			$id = $reference['type'] . ':' . $reference['slug'] . ':' . $reference['version'];
			if ( isset( $seen[ $id ] ) ) { throw new RuntimeException( 'duplicate_reference' ); } $seen[ $id ] = true;
		}
		foreach ( $data['bindings'] as $id => $product ) {
			if ( ! self::product( $product ) || ! self::only_fields( $product, array( 'type', 'slug', 'origin' ) ) || ! is_string( $id ) || ! preg_match( '/^[A-Za-z0-9-]{1,100}:' . preg_quote( $product['type'] . ':' . $product['slug'], '/' ) . '$/D', $id ) ) { throw new RuntimeException( 'invalid_bindings' ); }
		}
		return array( 'data' => $data, 'digest' => hash( 'sha256', $payload ), 'key_id' => $outer['key_id'] );
	}

	private static function product( $product ) {
		return is_array( $product ) && isset( $product['type'], $product['slug'], $product['origin'] )
			&& in_array( $product['type'], array( 'plugin', 'theme', 'core' ), true ) && 'wordpress.org' === $product['origin']
			&& is_string( $product['slug'] ) && preg_match( '/^[a-z0-9][a-z0-9-]{0,99}$/D', $product['slug'] )
			&& ( 'core' !== $product['type'] || 'wordpress' === $product['slug'] );
	}

	private function seal_storage( $bytes ) {
		if ( null === $this->storage_key ) { return $bytes; }
		$nonce = random_bytes( SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES );
		return self::STORAGE_MAGIC . $nonce . sodium_crypto_aead_xchacha20poly1305_ietf_encrypt(
			$bytes, self::STORAGE_MAGIC . $this->storage_scope, $nonce, $this->storage_key
		);
	}

	private function open_storage( $bytes ) {
		if ( null === $this->storage_key ) { return $bytes; }
		$offset = strlen( self::STORAGE_MAGIC );
		$length = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
		if ( 0 !== strpos( $bytes, self::STORAGE_MAGIC ) || strlen( $bytes ) < $offset + $length + SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_ABYTES ) { throw new RuntimeException( 'invalid_cache' ); }
		$plain = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(
			substr( $bytes, $offset + $length ), self::STORAGE_MAGIC . $this->storage_scope, substr( $bytes, $offset, $length ), $this->storage_key
		);
		if ( false === $plain ) { throw new RuntimeException( 'invalid_cache' ); }
		return $plain;
	}

	private function state_name() {
		return null === $this->storage_key ? 'references.json' : 'references.enc';
	}

	private function locked( $callback ) {
		$lock = false;
		try {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Require local OS access; remote filesystem transports cannot provide flock and atomic rename.
			if ( false === $this->directory || ! is_dir( $this->directory ) || ! is_writable( $this->directory ) || 0 === $this->ttl || count( $this->keys ) > 10 ) { throw new RuntimeException( 'cache_unavailable' ); }
			foreach ( array( $this->state_name(), 'references.tmp', 'references.lock' ) as $name ) {
				$path = $this->directory . '/' . $name;
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- Verify the same local files used by the locked transaction.
				if ( is_link( $path ) || ( file_exists( $path ) && ( ! is_file( $path ) || ! is_writable( $path ) ) ) ) { throw new RuntimeException( 'unsafe_cache' ); }
			}
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Nonblocking flock requires a local file handle, not FTP/SSH filesystem transport.
			$lock = @fopen( $this->directory . '/references.lock', 'c+b' );
			if ( false === $lock || ! flock( $lock, LOCK_EX | LOCK_NB ) ) { throw new RuntimeException( 'cache_busy' ); }
			return $callback();
		} catch ( Throwable $e ) {
			return array( 'status' => 'cache_unavailable' );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Always release the local transaction lock.
		} finally { if ( is_resource( $lock ) ) { flock( $lock, LOCK_UN ); fclose( $lock ); } }
	}

	private function state() {
		$path = $this->directory . '/' . $this->state_name();
		if ( ! file_exists( $path ) ) { return array( 'schema' => 1, 'blocked' => false, 'envelope' => null, 'imported_at' => 0, 'usable_until' => 0 ); }
		$state = self::decode( $this->open_storage( self::read_local( $path, self::MAX_STATE ) ) );
		if ( ! isset( $state['schema'], $state['blocked'], $state['imported_at'], $state['usable_until'] ) || ! array_key_exists( 'envelope', $state ) || 1 !== $state['schema'] || ! is_bool( $state['blocked'] ) || ! is_int( $state['imported_at'] ) || ! is_int( $state['usable_until'] ) || ( null !== $state['envelope'] && ! is_string( $state['envelope'] ) ) ) { throw new RuntimeException( 'invalid_cache' ); }
		return $state;
	}

	private function write( $state ) {
		$bytes = $this->seal_storage( json_encode( $state, JSON_THROW_ON_ERROR ) );
		if ( strlen( $bytes ) > self::MAX_STATE ) { throw new RuntimeException( 'size_limit' ); }
		$temp = $this->directory . '/references.tmp';
		// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Remove only this transaction's fixed private temporary file, without filter-controlled paths.
		if ( strlen( $bytes ) !== @file_put_contents( $temp, $bytes ) ) { @unlink( $temp ); throw new RuntimeException( 'write_failed' ); }
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- Enforce local private permissions before publishing the new state.
		if ( ! @chmod( $temp, 0600 ) ) { throw new RuntimeException( 'permissions_failed' ); }
		// phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename,WordPress.WP.AlternativeFunctions.unlink_unlink -- Atomic same-directory rename while holding flock; transport moves/copies do not preserve this guarantee.
		if ( ! @rename( $temp, $this->directory . '/' . $this->state_name() ) ) { @unlink( $temp ); throw new RuntimeException( 'write_failed' ); }
	}

	/** Failure is latched before validation; the old envelope is retained but unusable. */
	public function import_file( $path, $now ) {
		return $this->import_attempt( function () use ( $path ) { return self::read_local( $path, self::MAX_INPUT ); }, $now );
	}

	/** Opaque signed JSON from an authorized manual form; never sanitize its bytes. */
	public function import_json( $json, $now ) {
		return $this->import_attempt( function () use ( $json ) { return $json; }, $now );
	}

	private function import_attempt( $reader, $now ) {
		return $this->locked( function () use ( $reader, $now ) {
			$state = $this->state(); $state['blocked'] = true; $this->write( $state );
			try {
				$envelope = $reader(); $verified = $this->verified( $envelope, $now );
				$usable_until = min( $verified['data']['expires_at'], $now + $this->ttl );
				if ( null !== $state['envelope'] ) {
					$prior = $this->verified( $state['envelope'], $now, false );
					if ( $verified['data']['sequence'] < $prior['data']['sequence'] || ( $verified['data']['sequence'] === $prior['data']['sequence'] && $verified['digest'] !== $prior['digest'] ) ) { throw new RuntimeException( 'rollback_rejected' ); }
					if ( $verified['digest'] === $prior['digest'] ) {
						$usable_until = min( $usable_until, $state['usable_until'] );
						if ( $now >= $usable_until ) { throw new RuntimeException( 'expired' ); }
						$now = $state['imported_at'];
					}
				}
				$this->write( array( 'schema' => 1, 'blocked' => false, 'envelope' => $envelope, 'imported_at' => $now, 'usable_until' => $usable_until ) );
				return array( 'status' => 'imported', 'sequence' => $verified['data']['sequence'], 'expires_at' => $usable_until );
			} catch ( Throwable $e ) {
				$reasons = array( 'crypto_unavailable', 'invalid_input', 'untrusted_signer', 'signature_failed', 'invalid_metadata', 'expired', 'invalid_catalog', 'duplicate_reference', 'invalid_bindings', 'rollback_rejected', 'invalid_path', 'read_failed', 'size_limit', 'write_failed' );
				return array( 'status' => 'import_failed', 'reason' => in_array( $e->getMessage(), $reasons, true ) ? $e->getMessage() : 'invalid_json' );
			}
		} );
	}

	public function load( $now ) {
		if ( $this->directory_missing ) { return array( 'status' => 'missing' ); }
		return $this->locked( function () use ( $now ) {
			$state = $this->state();
			if ( $state['blocked'] ) { return array( 'status' => 'import_failed' ); }
			if ( null === $state['envelope'] ) { return array( 'status' => 'missing' ); }
			try {
				$verified = $this->verified( $state['envelope'], $now, false );
				if ( $state['imported_at'] < $verified['data']['issued_at'] || $state['imported_at'] > $now || $state['usable_until'] <= $state['imported_at'] || $state['usable_until'] > $verified['data']['expires_at'] ) { throw new RuntimeException( 'invalid_clock' ); }
				$expires = min( $state['usable_until'], $state['imported_at'] + $this->ttl );
				$summary = array( 'data_kind' => self::data_kind( $verified['data'] ), 'sequence' => $verified['data']['sequence'], 'reference_count' => count( $verified['data']['references'] ), 'binding_count' => count( $verified['data']['bindings'] ), 'imported_at' => $state['imported_at'], 'issued_at' => $verified['data']['issued_at'], 'expires_at' => $expires );
				if ( $now >= $expires ) { return array_merge( $summary, array( 'status' => 'expired' ) ); }
				return array_merge( $summary, array( 'status' => 'fresh', 'data' => $verified['data'], 'key_id' => $verified['key_id'] ) );
			} catch ( Throwable $e ) { return array( 'status' => 'verification_failed' ); }
		} );
	}

	/** Legacy bundles cannot silently become real reference data. */
	private static function data_kind( array $data ) {
		foreach ( $data['references'] as $reference ) {
			if ( 0 === strpos( $reference['reference_id'], 'SYNTHETIC-' ) ) { return 'synthetic'; }
		}
		return isset( $data['data_kind'] ) ? $data['data_kind'] : 'unknown';
	}

	/** Always revalidate cache freshness before granting package identity. */
	public function resolve_product( $approved_root, $directory, array $metadata, $now ) {
		$cached = $this->load( $now );
		if ( 'fresh' !== $cached['status'] ) { return array( 'identity_verified' => false, 'identity_status' => 'reference_' . $cached['status'], 'origin' => 'unknown' ); }
		return ( new NWPCM_Product_Identity( $approved_root, $cached['data']['references'] ) )->resolve( $directory, $metadata );
	}

	/** Offline end-to-end entry point: do not reuse an earlier resolved identity. */
	public function assess_fixture( $approved_root, $directory, array $metadata, $fixture_json, $feed_fetched_at, $feed_generated_at, $now ) {
		$cached = $this->load( $now );
		if ( 'fresh' !== $cached['status'] ) { return array( 'status' => 'unknown_identity', 'reference_status' => $cached['status'], 'findings' => array(), 'synthetic' => true ); }
		$identity = ( new NWPCM_Product_Identity( $approved_root, $cached['data']['references'] ) )->resolve( $directory, $metadata );
		$source = new NWPCM_Wordfence_Fixture_Source( $fixture_json, $feed_fetched_at, $feed_generated_at, $cached['data']['bindings'] );
		$result = ( new NWPCM_Advisory_Matcher() )->assess( $identity, $source, $now );
		$result['reference_status'] = 'fresh';
		$result['identity_status'] = $identity['identity_status'];
		return $result;
	}
}
