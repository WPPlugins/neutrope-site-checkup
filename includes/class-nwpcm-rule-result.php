<?php
/**
 * Review Guard rule result value object.
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Represents a single Review Guard finding.
 */
class NWPCM_Rule_Result {

	const SEVERITY_ERROR   = 'error';
	const SEVERITY_WARNING = 'warning';
	const SEVERITY_INFO    = 'info';

	/**
	 * Build a normalized rule result array.
	 *
	 * @param string $severity  Severity key.
	 * @param string $rule      Rule code.
	 * @param string $file      Relative file path.
	 * @param int    $line      Line number, or 0 when unavailable.
	 * @param string $message   Human-readable message.
	 * @param string $snippet   Matched snippet.
	 * @param string $suggestion Suggested fix.
	 * @return array
	 */
	public static function make( $severity, $rule, $file, $line, $message, $snippet = '', $suggestion = '' ) {
		$allowed = array( self::SEVERITY_ERROR, self::SEVERITY_WARNING, self::SEVERITY_INFO );
		if ( ! in_array( $severity, $allowed, true ) ) {
			$severity = self::SEVERITY_WARNING;
		}

		return array(
			'category'   => 'review_policy',
			'confidence' => 'heuristic',
			'severity'   => $severity,
			'rule'       => (string) $rule,
			'file'       => (string) $file,
			'line'       => max( 0, (int) $line ),
			'message'    => (string) $message,
			'snippet'    => NWPCM_Scan_Policy::redact( $snippet ),
			'suggestion' => (string) $suggestion,
		);
	}

	/**
	 * Keep snippets compact for option storage and admin display.
	 *
	 * @param string $snippet Snippet.
	 * @return string
	 */
	private static function trim_snippet( $snippet ) {
		$snippet = trim( (string) $snippet );
		if ( function_exists( 'mb_substr' ) ) {
			return mb_substr( $snippet, 0, 240 );
		}
		return substr( $snippet, 0, 240 );
	}
}
