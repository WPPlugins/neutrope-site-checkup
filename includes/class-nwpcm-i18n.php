<?php
/** Display-only localization; persisted diagnostic evidence is never rewritten. */
if ( ! defined( 'ABSPATH' ) ) { exit; }
class NWPCM_I18n {
    public static function stored_text( $text ) {
        switch ( $text ) {
            case 'Potential trialware, locked feature, Pro upsell, or free-limit language found.': return __( 'Potential trialware, locked feature, Pro upsell, or free-limit language found.', 'neutrope-site-checkup' );
            case 'Review whether functionality is actually locked or time-limited. Upsell wording alone does not establish a policy violation.': return __( 'Review whether functionality is actually locked or time-limited. Upsell wording alone does not establish a policy violation.', 'neutrope-site-checkup' );
            case 'PHPCS ignore for unslashed or unsanitized input found.': return __( 'PHPCS ignore for unslashed or unsanitized input found.', 'neutrope-site-checkup' );
            case 'Remove the ignore and make wp_unslash() plus a WordPress sanitizer visible inline.': return __( 'Remove the ignore and make wp_unslash() plus a WordPress sanitizer visible inline.', 'neutrope-site-checkup' );
            case 'Raw request input without visible wp_unslash(); manual security review required.': return __( 'Raw request input without visible wp_unslash(); manual security review required.', 'neutrope-site-checkup' );
            case 'Validate type and authorization, then unslash and sanitize each input. This heuristic does not prove exploitability.': return __( 'Validate type and authorization, then unslash and sanitize each input. This heuristic does not prove exploitability.', 'neutrope-site-checkup' );
            case 'Custom Sanitizer helper receives a raw request superglobal.': return __( 'Custom Sanitizer helper receives a raw request superglobal.', 'neutrope-site-checkup' );
            case 'Custom Sanitizer helper usage found.': return __( 'Custom Sanitizer helper usage found.', 'neutrope-site-checkup' );
            case 'Make wp_unslash() plus a WordPress standard sanitizer visible inline before any helper indirection.': return __( 'Make wp_unslash() plus a WordPress standard sanitizer visible inline before any helper indirection.', 'neutrope-site-checkup' );
            case 'Old short prefix found in docs.': return __( 'Old short prefix found in docs.', 'neutrope-site-checkup' );
            case 'Short generic prefix appears in a public WordPress identifier.': return __( 'Short generic prefix appears in a public WordPress identifier.', 'neutrope-site-checkup' );
            case 'Short prefix found in a lower-risk context. Confirm it is not a public WordPress identifier.': return __( 'Short prefix found in a lower-risk context. Confirm it is not a public WordPress identifier.', 'neutrope-site-checkup' );
            case 'Use Neutrope standard prefixes such as NEUTROPE_{PLUGIN}_..., neutrope_{plugin}_..., or neutrope-{plugin}-... for public identifiers.': return __( 'Use Neutrope standard prefixes such as NEUTROPE_{PLUGIN}_..., neutrope_{plugin}_..., or neutrope-{plugin}-... for public identifiers.', 'neutrope-site-checkup' );
            case 'Documentation may contain an old identifier after a prefix change.': return __( 'Documentation may contain an old identifier after a prefix change.', 'neutrope-site-checkup' );
            case 'Update docs to match the current public identifiers used in code.': return __( 'Update docs to match the current public identifiers used in code.', 'neutrope-site-checkup' );
            case 'ZIP file is not readable.': return __( 'ZIP file is not readable.', 'neutrope-site-checkup' );
            case 'Provide a readable WordPress.org submission ZIP path.': return __( 'Provide a readable WordPress.org submission ZIP path.', 'neutrope-site-checkup' );
            case 'ZipArchive is not available in this PHP environment.': return __( 'ZipArchive is not available in this PHP environment.', 'neutrope-site-checkup' );
            case 'Run ZIP structure checks in an environment with the PHP Zip extension enabled.': return __( 'Run ZIP structure checks in an environment with the PHP Zip extension enabled.', 'neutrope-site-checkup' );
            case 'ZIP file could not be opened.': return __( 'ZIP file could not be opened.', 'neutrope-site-checkup' );
            case 'Rebuild the ZIP with git archive or another reliable ZIP tool.': return __( 'Rebuild the ZIP with git archive or another reliable ZIP tool.', 'neutrope-site-checkup' );
            case 'ZIP root must contain exactly one plugin folder.': return __( 'ZIP root must contain exactly one plugin folder.', 'neutrope-site-checkup' );
            case 'Rebuild with git archive --prefix={plugin-slug}/.': return __( 'Rebuild with git archive --prefix={plugin-slug}/.', 'neutrope-site-checkup' );
            case 'ZIP root folder does not match the expected plugin slug.': return __( 'ZIP root folder does not match the expected plugin slug.', 'neutrope-site-checkup' );
            case 'Unsafe archive entry path.': return __( 'Unsafe archive entry path.', 'neutrope-site-checkup' );
            case 'Rebuild the archive without absolute paths or traversal.': return __( 'Rebuild the archive without absolute paths or traversal.', 'neutrope-site-checkup' );
            case 'Forbidden file or directory found in submission ZIP.': return __( 'Forbidden file or directory found in submission ZIP.', 'neutrope-site-checkup' );
            case 'Exclude hidden, build, and development files from the WordPress.org submission ZIP.': return __( 'Exclude hidden, build, and development files from the WordPress.org submission ZIP.', 'neutrope-site-checkup' );
            case 'Hidden file found in submission ZIP.': return __( 'Hidden file found in submission ZIP.', 'neutrope-site-checkup' );
            case 'Use .gitattributes export-ignore and git archive to build the ZIP.': return __( 'Use .gitattributes export-ignore and git archive to build the ZIP.', 'neutrope-site-checkup' );
            case '更新が利用可能': return __( 'Update available', 'neutrope-site-checkup' );
            case '要件を満たし、更新もありません': return __( 'Requirements met; no updates available', 'neutrope-site-checkup' );
            case 'complete': return __( 'Complete', 'neutrope-site-checkup' );
            case 'partial': return __( 'Partial', 'neutrope-site-checkup' );
            case 'failed': return __( 'Failed', 'neutrope-site-checkup' );
            case 'not_scanned': return __( 'Not scanned', 'neutrope-site-checkup' );
            case 'unknown': return __( 'Unknown', 'neutrope-site-checkup' );
            case 'unknown (legacy)': return __( 'Unknown (legacy)', 'neutrope-site-checkup' );
            case 'error': return __( 'Errors', 'neutrope-site-checkup' );
            case 'warning': return __( 'Warnings', 'neutrope-site-checkup' );
            case 'info': return __( 'Info', 'neutrope-site-checkup' );
        }
        // translators: 1: installed version, 2: required version.
        if ( preg_match( '~^現在の WP (.+) が要求 (.+) 未満$~D', $text, $matches ) ) { return sprintf( __( 'Current WP %1$s is below required %2$s', 'neutrope-site-checkup' ), $matches[ 1 ], $matches[ 2 ] ); }
        // translators: 1: installed version, 2: required version.
        if ( preg_match( '~^現在の PHP (.+) が要求 (.+) 未満$~D', $text, $matches ) ) { return sprintf( __( 'Current PHP %1$s is below required %2$s', 'neutrope-site-checkup' ), $matches[ 1 ], $matches[ 2 ] ); }
        // translators: 1: saved metadata or plugin slug.
        if ( preg_match( '~^要件メタデータ不足: (.+)$~D', $text, $matches ) ) { return sprintf( __( 'Missing requirement metadata: %s', 'neutrope-site-checkup' ), $matches[ 1 ] ); }
        // translators: 1: saved metadata or plugin slug.
        if ( preg_match( '~^Rebuild the ZIP with --prefix=(.+)/\\.$~D', $text, $matches ) ) { return sprintf( __( 'Rebuild the ZIP with --prefix=%s/.', 'neutrope-site-checkup' ), $matches[ 1 ] ); }
        return $text; // Unknown historical or third-party evidence is preserved verbatim.
    }
}
