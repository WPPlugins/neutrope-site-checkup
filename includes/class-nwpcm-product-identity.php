<?php
/** Offline, explicit package identity verification. @package Neutrope\WPCompatibilityMonitor */
if ( ! defined( 'ABSPATH' ) ) { exit; }

/**
 * Trusted references are injected by the application, NEVER read from the target.
 * Only exact complete package fingerprints establish origin. No network access.
 */
class NWPCM_Product_Identity {
	private $root;
	private $references;
	const MAX_BYTES = 16777216;
	const MAX_ENTRIES = 2000;

	public function __construct( $approved_root, array $trusted_references ) {
		$this->root = self::local_path( $approved_root ) ? realpath( $approved_root ) : false;
		$this->references = $trusted_references;
	}

	private static function local_path( $path ) {
		return is_string( $path ) && '' !== $path && false === strpos( $path, '://' )
			&& false === strpos( $path, "\0" ) && 0 !== strpos( str_replace( '\\', '/', $path ), '//' );
	}

	private static function within( $path, $root ) {
		$path = str_replace( '\\', '/', $path );
		$root = rtrim( str_replace( '\\', '/', $root ), '/' );
		if ( '\\' === DIRECTORY_SEPARATOR ) { $path = strtolower( $path ); $root = strtolower( $root ); }
		return $path === $root || 0 === strpos( $path, $root . '/' );
	}

	/** Full file-set fingerprint; missing, extra and changed files all affect it. */
	private function fingerprint( $directory ) {
		$started = microtime( true );
		$bytes = 0;
		$visited = 0;
		$hashes = array();
		$iterator = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $directory, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
		foreach ( $iterator as $entry ) {
			if ( ++$visited > self::MAX_ENTRIES || microtime( true ) - $started >= 8 ) { throw new RuntimeException( 'budget_exceeded' ); }
			$path = $entry->getPathname();
			$real = realpath( $path );
			if ( $entry->isLink() || false === $real || ! self::within( $real, $directory ) ) { throw new RuntimeException( 'unsafe_path' ); }
			if ( $entry->isDir() ) { continue; }
			if ( ! $entry->isFile() || ! $entry->isReadable() ) { throw new RuntimeException( 'unreadable_package' ); }
			$relative = str_replace( '\\', '/', substr( $path, strlen( $directory ) + 1 ) );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- Bounded read-only local hashing, no full-file load.
			$handle = @fopen( $path, 'rb' );
			if ( false === $handle ) { throw new RuntimeException( 'unreadable_package' ); }
			try {
				$before = fstat( $handle );
				$context = hash_init( 'sha256' );
				while ( ! feof( $handle ) ) {
					if ( $bytes >= self::MAX_BYTES || microtime( true ) - $started >= 8 ) { throw new RuntimeException( 'budget_exceeded' ); }
					// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread -- Enforce byte/time budgets while hashing; avoid loading whole files.
					$chunk = fread( $handle, min( 8192, self::MAX_BYTES - $bytes ) );
					if ( false === $chunk || ( '' === $chunk && ! feof( $handle ) ) ) { throw new RuntimeException( 'unreadable_package' ); }
					$bytes += strlen( $chunk );
					hash_update( $context, $chunk );
				}
				$after = fstat( $handle );
				if ( false === $before || false === $after || $before['size'] !== $after['size'] || $before['mtime'] !== $after['mtime'] ) { throw new RuntimeException( 'changed_during_read' ); }
				$hashes[ $relative ] = hash_final( $context );
			} finally {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- Close the bounded hashing stream.
				fclose( $handle );
			}
		}
		if ( empty( $hashes ) ) { throw new RuntimeException( 'empty_package' ); }
		ksort( $hashes, SORT_STRING );
		$encoded = json_encode( $hashes, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR );
		return hash( 'sha256', $encoded );
	}

	/**
	 * Metadata can veto identity but cannot grant it. Never trust identity_verified
	 * or origin supplied by headers. A reference must come from a trusted channel.
	 */
	public function resolve( $directory, array $metadata ) {
		$result = array( 'identity_verified' => false, 'identity_status' => 'unknown', 'origin' => 'unknown', 'type' => '', 'slug' => '', 'version' => '', 'active' => isset( $metadata['active'] ) && true === $metadata['active'] );
		if ( ! isset( $metadata['type'], $metadata['version'] ) || ! in_array( $metadata['type'], array( 'plugin', 'theme', 'core' ), true ) || ! NWPCM_Advisory_Version::supported( $metadata['version'] ) ) {
			$result['identity_status'] = 'invalid_metadata'; return $result;
		}
		$result['type'] = $metadata['type'];
		$result['version'] = $metadata['version'];
		if ( ! empty( $metadata['private'] ) || ! empty( $metadata['fork'] ) ) {
			$result['identity_status'] = ! empty( $metadata['fork'] ) ? 'declared_fork' : 'declared_private'; return $result;
		}
		$update_uri = isset( $metadata['update_uri'] ) ? $metadata['update_uri'] : '';
		if ( ! is_string( $update_uri ) ) { $result['identity_status'] = 'invalid_metadata'; return $result; }
		if ( '' !== $update_uri && ! preg_match( '#^https://wordpress\.org/(plugins|themes)/[a-z0-9-]+/?$#D', $update_uri ) ) {
			$result['identity_status'] = 'private_update_source'; return $result;
		}
		if ( false === $this->root || ! self::local_path( $directory ) ) {
			$result['identity_status'] = 'unsafe_path'; return $result;
		}
		$real = realpath( $directory );
		if ( false === $real || is_link( $directory ) || ! is_dir( $real ) || ! self::within( $real, $this->root ) ) { $result['identity_status'] = 'unsafe_path'; return $result; }
		if ( count( $this->references ) > 1000 ) { $result['identity_status'] = 'invalid_catalog'; return $result; }
		foreach ( $this->references as $reference ) {
			if ( ! is_array( $reference ) || ! isset( $reference['type'], $reference['slug'], $reference['version'], $reference['origin'], $reference['fingerprint'], $reference['reference_id'] )
				|| ! in_array( $reference['type'], array( 'plugin', 'theme', 'core' ), true ) || 'wordpress.org' !== $reference['origin']
				|| ! is_string( $reference['slug'] ) || ! preg_match( '/^[a-z0-9][a-z0-9-]{0,99}$/D', $reference['slug'] )
				|| ( 'core' === $reference['type'] && 'wordpress' !== $reference['slug'] )
				|| ! NWPCM_Advisory_Version::supported( $reference['version'] )
				|| ! is_string( $reference['fingerprint'] ) || ! preg_match( '/^[a-f0-9]{64}$/D', $reference['fingerprint'] )
				|| ! is_string( $reference['reference_id'] ) || ! preg_match( '/^[A-Za-z0-9-]{1,100}$/D', $reference['reference_id'] ) ) { $result['identity_status'] = 'invalid_catalog'; return $result; }
		}
		try { $fingerprint = $this->fingerprint( $real ); } catch ( Throwable $e ) {
			// Only fixed reason codes may leave this boundary; never filesystem errors.
			$reasons = array( 'budget_exceeded', 'unsafe_path', 'unreadable_package', 'empty_package', 'changed_during_read' );
			$result['identity_status'] = in_array( $e->getMessage(), $reasons, true ) ? $e->getMessage() : 'unreadable_package'; return $result;
		}
		$matches = array();
		foreach ( $this->references as $reference ) {
			if ( $reference['type'] === $metadata['type'] && $reference['version'] === $metadata['version'] && hash_equals( $reference['fingerprint'], $fingerprint ) ) { $matches[] = $reference; }
		}
		if ( 1 !== count( $matches ) ) { $result['identity_status'] = count( $matches ) > 1 ? 'ambiguous_reference' : 'unverified_or_modified'; return $result; }
		$match = $matches[0];
		if ( '' !== $update_uri && rtrim( $update_uri, '/' ) !== 'https://wordpress.org/' . ( 'theme' === $match['type'] ? 'themes' : 'plugins' ) . '/' . $match['slug'] ) { $result['identity_status'] = 'conflicting_metadata'; return $result; }
		$result['identity_verified'] = true;
		$result['identity_status'] = 'verified_package';
		$result['origin'] = $match['origin'];
		$result['slug'] = $match['slug'];
		$result['reference_id'] = $match['reference_id'];
		return $result;
	}
}
