<?php
/**
 * Ships a collected report to the central endpoint over an authenticated POST.
 *
 * Auth mirrors the existing EasyCloud purge-hook pattern: a bearer token the
 * server validates in constant time. The last result is stored so the admin
 * screen can show whether reporting is actually working.
 */

defined( 'ABSPATH' ) || exit;

class EasyCloud_Sentinel_Reporter {

	const LAST_OPTION = 'easycloud_sentinel_last';

	/** @var array */
	private $settings;

	public function __construct( array $settings ) {
		$this->settings = $settings;
	}

	/**
	 * Whether a report could be sent at all. Callers ask this before building a
	 * report, so nothing is collected when there is nowhere to send it.
	 *
	 * @return array|null Null when ready; otherwise the failure, already recorded.
	 */
	public function preflight() {
		$endpoint = trim( (string) ( $this->settings['endpoint'] ?? '' ) );
		$token    = trim( (string) ( $this->settings['token'] ?? '' ) );

		if ( '' === $endpoint || '' === $token ) {
			return $this->finish( false, 0, __( 'Endpoint or token not configured.', 'easycloud-fleet-report' ) );
		}
		if ( ! wp_http_validate_url( $endpoint ) || 'https' !== strtolower( (string) wp_parse_url( $endpoint, PHP_URL_SCHEME ) ) ) {
			return $this->finish( false, 0, __( 'Endpoint URL is invalid.', 'easycloud-fleet-report' ) );
		}
		return null;
	}

	/**
	 * @param array $report
	 * @return array{ ok:bool, code:int, message:string, at:int }
	 */
	public function send( array $report ) {
		$not_ready = $this->preflight();
		if ( null !== $not_ready ) {
			return $not_ready;
		}
		$endpoint = trim( (string) $this->settings['endpoint'] );
		$token    = trim( (string) $this->settings['token'] );

		$body = wp_json_encode( $report );
		$resp = wp_remote_post(
			$endpoint,
			array(
				'timeout'     => 20,
				'redirection' => 0,
				'headers'     => array(
					'Content-Type'  => 'application/json',
					'Authorization' => 'Bearer ' . $token,
					'User-Agent'    => 'EasyCloud-Sentinel/' . EASYCLOUD_SENTINEL_VERSION,
				),
				'body'        => $body,
			)
		);

		if ( is_wp_error( $resp ) ) {
			return $this->finish( false, 0, $resp->get_error_message() );
		}

		$code = (int) wp_remote_retrieve_response_code( $resp );
		$ok   = ( $code >= 200 && $code < 300 );
		return $this->finish( $ok, $code, $ok ? __( 'Report accepted.', 'easycloud-fleet-report' ) : wp_remote_retrieve_response_message( $resp ) );
	}

	/** @return array last result, or null */
	public function last() {
		$v = get_option( self::LAST_OPTION, null );
		return is_array( $v ) ? $v : null;
	}

	private function finish( $ok, $code, $message ) {
		$result = array(
			'ok'      => (bool) $ok,
			'code'    => (int) $code,
			'message' => (string) $message,
			'at'      => time(),
		);
		update_option( self::LAST_OPTION, $result, false );
		return $result;
	}
}
