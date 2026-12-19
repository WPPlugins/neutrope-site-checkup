<?php
/**
 * Shared, local-only Review Guard policy.
 *
 * @package Neutrope\WPCompatibilityMonitor
 */
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/** Resource and authorization boundaries; never supplied by request parameters. */
class NWPCM_Scan_Policy {
	const RULE_VERSION = '2026.12.06';
	const MAX_FILES = 2000;
	const MAX_BYTES = 16777216;
	const MAX_FILE_BYTES = 524288;
	const MAX_RESULTS = 1000;
	const MAX_ENTRIES = 5000;
	const MAX_SECONDS = 8;

	/** Require code-management privileges, including network authority on multisite. */
	public static function allowed() {
		return current_user_can( 'manage_options' ) && current_user_can( 'update_plugins' )
			&& ( ! is_multisite() || current_user_can( 'manage_network_plugins' ) );
	}

	/** Resolve only local paths within explicitly approved plugin roots. */
	public static function resolve( $path ) {
		if ( ! is_string( $path ) || false !== strpos( $path, '://' ) || false !== strpos( $path, "\0" ) ) {
			return false;
		}
		$real = realpath( $path );
		$root = realpath( WP_PLUGIN_DIR );
		if ( false === $real || false === $root || is_link( $path ) ) {
			return false;
		}
		$normalized = str_replace( '\\', '/', $real );
		$base = rtrim( str_replace( '\\', '/', $root ), '/' );
		if ( '\\' === DIRECTORY_SEPARATOR ) {
			$normalized = strtolower( $normalized );
			$base = strtolower( $base );
		}
		return $normalized === $base || 0 === strpos( $normalized, $base . '/' ) ? $real : false;
	}

	/** Persist identifiers relative to the approved root, never server paths. */
	public static function label( $path ) {
		$real = self::resolve( $path );
		if ( false === $real ) {
			return '';
		}
		$root = realpath( WP_PLUGIN_DIR );
		return 'plugins/' . ltrim( str_replace( '\\', '/', substr( $real, strlen( $root ) ) ), '/' );
	}

	/** Source snippets are intentionally not retained: arbitrary secrets cannot be reliably recognized. */
	public static function redact( $text ) {
		return '' === trim( (string) $text ) ? '' : '[Source omitted / ソース非保存]';
	}

	/** Remove source snippets and absolute paths from pre-hardening cached results. */
	public static function sanitize_result( array $result ) {
		foreach ( $result as $key => $value ) {
			if ( is_array( $value ) ) {
				$result[ $key ] = self::sanitize_result( $value );
			} elseif ( 'snippet' === $key ) {
				$result[ $key ] = self::redact( $value );
			} elseif ( in_array( $key, array( 'target_path', 'zip_path' ), true ) && is_string( $value ) && 0 !== strpos( $value, 'plugins/' ) ) {
				$result[ $key ] = self::label( $value );
			} elseif ( 'file' === $key && is_string( $value ) && preg_match( '#^(/|[A-Za-z]:|\\\\)#', $value ) ) {
				$result[ $key ] = basename( str_replace( '\\', '/', $value ) );
			}
		}
		return $result;
	}
}
