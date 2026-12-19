<?php
/**
 * 管理者向けメール通知。
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * メール通知クラス。
 */
class NWPCM_Email_Notifier {

	/**
	 * 最終通知状態を保存する option キー。
	 */
	const OPTION_LAST_NOTICE = 'nwpcm_last_email_notice';

	/**
	 * リマインド既定日数。
	 */
	const DEFAULT_REMINDER_DAYS = 7;

	/**
	 * 1セクションあたりのメール本文表示件数。
	 */
	const DEFAULT_MAX_ITEMS_PER_SECTION = 15;

	/**
	 * メール通知が有効か。
	 *
	 * @return bool
	 */
	public function is_enabled() {
		if ( defined( 'NWPCM_EMAIL_ENABLED' ) ) {
			return (bool) NWPCM_EMAIL_ENABLED;
		}
		return (bool) apply_filters( 'nwpcm_email_enabled', true );
	}

	/**
	 * 要確認項目をメール対象に含めるか。
	 *
	 * @return bool
	 */
	public function include_needs_check() {
		if ( defined( 'NWPCM_EMAIL_INCLUDE_NEEDS_CHECK' ) ) {
			return (bool) NWPCM_EMAIL_INCLUDE_NEEDS_CHECK;
		}
		return (bool) apply_filters( 'nwpcm_email_include_needs_check', true );
	}

	/**
	 * 1セクションあたりの最大表示件数を取得する（最小 1）。
	 *
	 * @return int
	 */
	public function get_max_items_per_section() {
		if ( defined( 'NWPCM_EMAIL_MAX_ITEMS_PER_SECTION' ) ) {
			$max = (int) NWPCM_EMAIL_MAX_ITEMS_PER_SECTION;
		} else {
			$max = (int) apply_filters( 'nwpcm_email_max_items_per_section', self::DEFAULT_MAX_ITEMS_PER_SECTION );
		}
		return $max < 1 ? 1 : $max;
	}

	/**
	 * リマインド日数を取得する（最小 1）。
	 *
	 * @return int
	 */
	public function get_reminder_days() {
		if ( defined( 'NWPCM_EMAIL_REMINDER_DAYS' ) ) {
			$days = (int) NWPCM_EMAIL_REMINDER_DAYS;
		} else {
			$days = (int) apply_filters( 'nwpcm_email_reminder_days', self::DEFAULT_REMINDER_DAYS );
		}
		return $days < 1 ? 1 : $days;
	}

	/**
	 * 通知先メールアドレス一覧を取得する。
	 *
	 * @return array
	 */
	public function get_recipients() {
		$admin   = sanitize_email( (string) get_option( 'admin_email' ) );
		$default = ( '' !== $admin && is_email( $admin ) ) ? array( $admin ) : array();
		$value   = defined( 'NWPCM_EMAIL_RECIPIENTS' ) ? NWPCM_EMAIL_RECIPIENTS : apply_filters( 'nwpcm_email_recipients', $default );

		return $this->normalize_recipients( $value );
	}

	/**
	 * 通知先候補をサニタイズして配列化する。
	 *
	 * @param mixed $value 配列またはカンマ区切り文字列。
	 * @return array
	 */
	private function normalize_recipients( $value ) {
		$list = is_array( $value ) ? $value : explode( ',', (string) $value );
		$out  = array();

		foreach ( $list as $email ) {
			$email = sanitize_email( trim( (string) $email ) );
			if ( '' !== $email && is_email( $email ) ) {
				$out[] = $email;
			}
		}

		return array_values( array_unique( $out ) );
	}

	/**
	 * 最終通知状態を取得する。
	 *
	 * @return array
	 */
	public function get_last_notice() {
		$state = get_option( self::OPTION_LAST_NOTICE, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * 診断結果を受けて、必要なら管理者へメール通知する。
	 *
	 * @param array $result 診断結果。
	 * @return void
	 */
	public function maybe_notify( $result ) {
		try {
			if ( ! is_array( $result ) || ! $this->is_enabled() ) {
				return;
			}

			$problems = $this->collect_problems( $result );
			$last     = $this->get_last_notice();

			if ( empty( $problems ) ) {
				if ( ! empty( $last['fingerprints'] ) ) {
					$this->save_state( (int) $last['sent_at'], array(), array(), (array) $last['recipients'], ! empty( $last['last_success'] ) );
				}
				return;
			}

			$recipients = $this->get_recipients();
			if ( empty( $recipients ) ) {
				return;
			}

			$fingerprints = $this->fingerprints_from( $problems );
			$last_fps     = isset( $last['fingerprints'] ) ? (array) $last['fingerprints'] : array();
			$last_sent    = isset( $last['sent_at'] ) ? (int) $last['sent_at'] : 0;
			$has_new      = count( array_diff( $fingerprints, $last_fps ) ) > 0;
			$reminder_due = $last_sent > 0 && ( time() - $last_sent ) >= ( $this->get_reminder_days() * DAY_IN_SECONDS );
			$first_time   = 0 === $last_sent;

			if ( ! ( $has_new || $reminder_due || $first_time ) ) {
				return;
			}

			$summary = $this->summarize( $problems );
			$subject = $this->build_subject( $problems );
			$body    = $this->build_body( $result, $problems, $summary );
			$sent    = wp_mail( $recipients, $subject, $body );

			$this->save_state(
				$sent ? time() : $last_sent,
				$sent ? $fingerprints : $last_fps,
				$summary,
				$recipients,
				(bool) $sent
			);
		} catch ( Throwable $e ) {
			unset( $e );
		}
	}

	/**
	 * 最終通知状態を保存する。
	 *
	 * @param int   $sent_at      最終送信成功日時。
	 * @param array $fingerprints 送信時点の fingerprint 一覧。
	 * @param array $summary      件数サマリー。
	 * @param array $recipients   通知先。
	 * @param bool  $success      直近送信の成否。
	 * @return void
	 */
	private function save_state( $sent_at, $fingerprints, $summary, $recipients, $success ) {
		update_option(
			self::OPTION_LAST_NOTICE,
			array(
				'sent_at'         => (int) $sent_at,
				'fingerprints'    => array_values( (array) $fingerprints ),
				'summary'         => (array) $summary,
				'recipients'      => array_values( (array) $recipients ),
				'last_attempt_at' => time(),
				'last_success'    => (bool) $success,
			),
			false
		);
	}

	/**
	 * 診断結果から通知対象（問題項目）を抽出する。
	 *
	 * @param array $result 診断結果。
	 * @return array
	 */
	private function collect_problems( $result ) {
		$problems = array();
		$plugins  = isset( $result['plugins'] ) && is_array( $result['plugins'] ) ? $result['plugins'] : array();
		$themes   = isset( $result['themes'] ) && is_array( $result['themes'] ) ? $result['themes'] : array();

		foreach ( $plugins as $plugin ) {
			$item = $this->problem_from_item( 'plugin', $plugin, isset( $plugin['file'] ) ? (string) $plugin['file'] : '' );
			if ( $item ) {
				$problems[] = $item;
			}
		}

		foreach ( array( 'current', 'parent' ) as $key ) {
			if ( isset( $themes[ $key ] ) && is_array( $themes[ $key ] ) ) {
				$item = $this->problem_from_item( 'theme', $themes[ $key ], isset( $themes[ $key ]['stylesheet'] ) ? (string) $themes[ $key ]['stylesheet'] : '' );
				if ( $item ) {
					$problems[] = $item;
				}
			}
		}

		$problems = $this->filter_needs_check_problems( $problems );
		usort( $problems, array( $this, 'sort_problems' ) );

		return $problems;
	}

	/**
	 * 設定に応じて「要確認のみ」の問題をメール対象から除外する。
	 *
	 * @param array $problems 問題項目。
	 * @return array
	 */
	private function filter_needs_check_problems( $problems ) {
		if ( $this->include_needs_check() ) {
			return $problems;
		}

		$out = array();
		foreach ( $problems as $problem ) {
			$status     = isset( $problem['status'] ) ? (string) $problem['status'] : '';
			$has_update = ! empty( $problem['has_update'] );
			if ( NWPCM_Scanner::STATUS_NEEDS_CHECK !== $status || $has_update ) {
				$out[] = $problem;
			}
		}

		return array_values( $out );
	}

	/**
	 * 1 項目を問題項目（または非該当の null）へ変換する。
	 *
	 * @param string $type プラグイン / テーマ種別。
	 * @param array  $data 項目データ。
	 * @param string $id   識別子（プラグインファイル / stylesheet）。
	 * @return array|null
	 */
	private function problem_from_item( $type, $data, $id ) {
		$status      = isset( $data['status'] ) ? (string) $data['status'] : NWPCM_Scanner::STATUS_OK;
		$has_update  = ! empty( $data['has_update'] );
		$new_version = isset( $data['new_version'] ) ? (string) $data['new_version'] : '';

		if ( NWPCM_Scanner::STATUS_OK === $status && ! $has_update ) {
			return null;
		}

		$item = array(
			'type'           => $type,
			'id'             => $id,
			'name'           => isset( $data['name'] ) ? (string) $data['name'] : $id,
			'version'        => isset( $data['version'] ) ? (string) $data['version'] : '',
			'new_version'    => $new_version,
			'status'         => $status,
			'has_update'     => $has_update,
			'reasons'        => isset( $data['reasons'] ) && is_array( $data['reasons'] ) ? $data['reasons'] : array(),
			'is_first_party' => ! empty( $data['is_first_party'] ),
		);
		$item['fingerprint'] = implode( '|', array( $type, $id, $status, $new_version ) );

		return $item;
	}

	/**
	 * 問題項目から fingerprint 一覧（ソート・重複排除済み）を作る。
	 *
	 * @param array $problems 問題項目。
	 * @return array
	 */
	private function fingerprints_from( $problems ) {
		$fps = array();
		foreach ( $problems as $problem ) {
			if ( isset( $problem['fingerprint'] ) ) {
				$fps[] = (string) $problem['fingerprint'];
			}
		}
		$fps = array_values( array_unique( $fps ) );
		sort( $fps );

		return $fps;
	}

	/**
	 * 問題項目を重要度・自社優先・名前順で並べ替える。
	 *
	 * @param array $a 問題項目。
	 * @param array $b 問題項目。
	 * @return int
	 */
	private function sort_problems( $a, $b ) {
		$rank = array(
			NWPCM_Scanner::STATUS_DANGER      => 0,
			NWPCM_Scanner::STATUS_NEEDS_CHECK => 1,
			NWPCM_Scanner::STATUS_CAUTION     => 2,
			NWPCM_Scanner::STATUS_OK          => 3,
		);
		$ra   = isset( $a['status'], $rank[ $a['status'] ] ) ? $rank[ $a['status'] ] : 99;
		$rb   = isset( $b['status'], $rank[ $b['status'] ] ) ? $rank[ $b['status'] ] : 99;

		if ( $ra !== $rb ) {
			return $ra - $rb;
		}

		$va = ! empty( $a['is_first_party'] ) ? 0 : 1;
		$vb = ! empty( $b['is_first_party'] ) ? 0 : 1;
		if ( $va !== $vb ) {
			return $va - $vb;
		}

		$na = isset( $a['name'] ) ? (string) $a['name'] : '';
		$nb = isset( $b['name'] ) ? (string) $b['name'] : '';

		return strcasecmp( $na, $nb );
	}

	/**
	 * 件数サマリーを作る。
	 *
	 * @param array $problems 問題項目。
	 * @return array
	 */
	private function summarize( $problems ) {
		$summary = array(
			NWPCM_Scanner::STATUS_DANGER      => 0,
			NWPCM_Scanner::STATUS_NEEDS_CHECK => 0,
			NWPCM_Scanner::STATUS_CAUTION     => 0,
			'update'                          => 0,
			'total'                           => 0,
		);

		foreach ( $problems as $problem ) {
			$status = isset( $problem['status'] ) ? $problem['status'] : NWPCM_Scanner::STATUS_OK;
			if ( isset( $summary[ $status ] ) ) {
				$summary[ $status ]++;
			}
			if ( ! empty( $problem['has_update'] ) ) {
				$summary['update']++;
			}
			$summary['total']++;
		}

		return $summary;
	}

	/**
	 * 件名を組み立てる。
	 *
	 * @param array $problems 問題項目。
	 * @return string
	 */
	private function build_subject( $problems ) {
		$has_danger = false;
		$has_needs  = false;
		foreach ( $problems as $problem ) {
			if ( NWPCM_Scanner::STATUS_DANGER === $problem['status'] ) {
				$has_danger = true;
			} elseif ( NWPCM_Scanner::STATUS_NEEDS_CHECK === $problem['status'] ) {
				$has_needs = true;
			}
		}

		if ( $has_danger ) {
			$severity = '危険項目があります';
		} elseif ( $has_needs ) {
			$severity = '要確認項目があります';
		} else {
			$severity = '更新が必要な項目があります';
		}

		$host = wp_parse_url( home_url( '/' ), PHP_URL_HOST );
		if ( empty( $host ) ) {
			$host = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		}

		return sprintf( '[%s] Compatibility Monitor: %s', $host, $severity );
	}

	/**
	 * 本文（text/plain）を組み立てる。
	 *
	 * @param array $result   診断結果。
	 * @param array $problems 問題項目。
	 * @param array $summary  件数サマリー。
	 * @return string
	 */
	private function build_body( $result, $problems, $summary ) {
		$site_name  = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$site_url   = home_url( '/' );
		$generated  = isset( $result['generated_at'] ) ? (int) $result['generated_at'] : 0;
		$wp_version = isset( $result['wp_version'] ) ? (string) $result['wp_version'] : '';
		$php_ver    = isset( $result['php_version'] ) ? (string) $result['php_version'] : '';
		$admin_url  = admin_url( 'tools.php?page=' . NWPCM_Admin_Page::MENU_SLUG );
		$lines      = array();

		$lines[] = 'WordPress 互換性診断で対応が必要な項目が見つかりました。';
		$lines[] = '';
		$lines[] = sprintf( 'サイト名: %s', $site_name );
		$lines[] = sprintf( 'サイトURL: %s', $site_url );
		if ( $generated > 0 ) {
			$lines[] = sprintf( '診断日時: %s', $this->format_time( $generated ) );
		}
		$lines[] = sprintf( 'WordPress: %1$s / PHP: %2$s', $wp_version, $php_ver );
		$lines[] = '';
		$lines[] = '== 件数サマリー ==';
		$lines[] = sprintf( '危険: %d 件', (int) $summary[ NWPCM_Scanner::STATUS_DANGER ] );
		$lines[] = sprintf( '要確認: %d 件', (int) $summary[ NWPCM_Scanner::STATUS_NEEDS_CHECK ] );
		$lines[] = sprintf( '注意: %d 件', (int) $summary[ NWPCM_Scanner::STATUS_CAUTION ] );
		$lines[] = sprintf( '更新あり: %d 件', (int) $summary['update'] );
		$lines[] = '';
		$lines[] = '== 対象一覧 ==';
		$lines   = array_merge( $lines, $this->build_item_lines( $problems, 'plugin', '[プラグイン]' ) );
		$lines   = array_merge( $lines, $this->build_item_lines( $problems, 'theme', '[テーマ]' ) );
		$lines[] = '';
		$lines[] = sprintf( '管理画面: %s', $admin_url );
		$lines[] = '';
		$lines[] = '-- Neutrope Site Checkup';

		return implode( "\n", $lines ) . "\n";
	}

	/**
	 * 指定種別の項目行を組み立てる。
	 *
	 * @param array  $problems 問題項目。
	 * @param string $type     種別。
	 * @param string $heading  見出しラベル。
	 * @return array
	 */
	private function build_item_lines( $problems, $type, $heading ) {
		$items = array();
		foreach ( $problems as $problem ) {
			if ( isset( $problem['type'] ) && $problem['type'] === $type ) {
				$items[] = $problem;
			}
		}

		if ( empty( $items ) ) {
			return array();
		}

		$lines   = array( $heading );
		$max     = $this->get_max_items_per_section();
		$total   = count( $items );
		$limited = array_slice( $items, 0, $max );
		$shown   = 0;

		foreach ( $limited as $item ) {
			$label   = NWPCM_Admin_Page::status_label( $item['status'] );
			$version = '' !== $item['version'] ? $item['version'] : '—';
			if ( ! empty( $item['has_update'] ) && '' !== $item['new_version'] ) {
				$version .= ' -> ' . $item['new_version'];
			}

			$vendor = ! empty( $item['is_first_party'] ) ? '自社' : '外部';
			$line   = sprintf( '- [%1$s][%2$s] %3$s (v%4$s)', $label, $vendor, $item['name'], $version );
			if ( ! empty( $item['reasons'] ) ) {
				$line .= ' / ' . implode( ', ', $item['reasons'] );
			}
			if ( '' !== $item['id'] ) {
				$line .= ' / ' . $item['id'];
			}
			$lines[] = $line;
			$shown++;
		}

		if ( $total > $shown ) {
			$lines[] = sprintf( 'ほか %d 件は管理画面で確認してください。', $total - $shown );
		}

		return $lines;
	}

	/**
	 * タイムスタンプをサイト設定の書式・タイムゾーンで整形する。
	 *
	 * @param int $timestamp UNIX タイムスタンプ。
	 * @return string
	 */
	private function format_time( $timestamp ) {
		$format = get_option( 'date_format', 'Y-m-d' ) . ' ' . get_option( 'time_format', 'H:i' );
		if ( function_exists( 'wp_date' ) ) {
			return (string) wp_date( $format, $timestamp );
		}
		return (string) date_i18n( $format, $timestamp );
	}
}
