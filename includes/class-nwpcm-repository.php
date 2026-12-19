<?php
/**
 * 診断結果の永続化（保存・読み出し）を担当するリポジトリ。
 *
 * 診断結果は option に保存し、管理画面表示・admin notice はこの値を「読むだけ」とする。
 * 重い外部通信（更新情報の取得）は行わない。
 *
 * @package Neutrope\WPCompatibilityMonitor
 */

// 直接アクセスを禁止する。
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * 診断結果リポジトリ。
 */
class NWPCM_Repository {

	/**
	 * 最終診断結果を保存する option キー。
	 */
	const OPTION_RESULT = 'nwpcm_last_result';

	/**
	 * 「結果が新鮮（直近で再診断済み）」であることを示す transient キー。
	 */
	const TRANSIENT_FRESH = 'nwpcm_result_fresh';

	/**
	 * 新鮮さ判定の有効期間（秒）。DAY_IN_SECONDS と同値（24 * 60 * 60）。
	 * クラス定数を実行時定義の定数で初期化しないようリテラルで保持する。
	 */
	const FRESH_TTL = 86400;

	/**
	 * 最終診断結果を取得する。
	 *
	 * @return array|null 診断結果配列。存在しない場合は null。
	 */
	public function get_result() {
		$result = get_option( self::OPTION_RESULT, array() );
		if ( ! is_array( $result ) || empty( $result ) ) {
			return null;
		}
		return $result;
	}

	/**
	 * 診断結果を保存する。
	 *
	 * @param array $result 診断結果配列。
	 * @return void
	 */
	public function save_result( array $result ) {
		// autoload を無効にして毎リクエストのメモリ負荷を避ける。
		update_option( self::OPTION_RESULT, $result, false );
		set_transient( self::TRANSIENT_FRESH, 1, self::FRESH_TTL );
	}

	/**
	 * 直近で再診断済み（結果が新鮮）かどうか。
	 *
	 * @return bool
	 */
	public function is_fresh() {
		return (bool) get_transient( self::TRANSIENT_FRESH );
	}

	/**
	 * 最終診断日時（UNIX タイムスタンプ）を取得する。
	 *
	 * @return int 未診断の場合は 0。
	 */
	public function get_generated_at() {
		$result = $this->get_result();
		if ( $result && isset( $result['generated_at'] ) ) {
			return (int) $result['generated_at'];
		}
		return 0;
	}

	/**
	 * 保存済みの診断結果を削除する。
	 *
	 * @return void
	 */
	public function delete() {
		delete_option( self::OPTION_RESULT );
		delete_transient( self::TRANSIENT_FRESH );
	}
}
