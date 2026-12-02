<?php
/**
 * Gathers a compact security posture report for this site.
 *
 * Everything here is cheap and read-only. The expensive analysis (vuln
 * matching, admin-drift baselining, cross-fleet correlation) happens centrally
 * — this just ships the facts. The uploads scan reuses the same webshell-token
 * heuristic as the central agent. It stops at a limit on PHP files read, a limit
 * on files and folders visited, or a time limit, whichever comes first, and says
 * so in the report when it did or when it met something it could not read.
 */

defined( 'ABSPATH' ) || exit;

class EasyCloud_Sentinel_Collector {

	/** @var array */
	private $settings;

	/** Same dynamic-execution tokens the central agent greps for. */
	const SUSPICIOUS_TOKENS = array(
		'eval(', 'base64_decode', 'gzinflate', 'gzuncompress', 'str_rot13',
		'shell_exec', 'passthru', 'system(', 'exec(', 'assert(',
		'create_function', 'move_uploaded_file', '$_POST', '$_GET',
		'$_REQUEST', '$_COOKIE', '$_FILES',
	);

	public function __construct( array $settings ) {
		$this->settings = $settings;
	}

	public function collect() {
		return array(
			'schema'       => 1,
			'site_id'      => $this->site_id(),
			'home_url'     => home_url(),
			'generated_at' => gmdate( 'c' ),
			'versions'     => $this->versions(),
			'plugins'      => $this->plugins(),
			'themes'       => $this->themes(),
			'admins'       => $this->admins(),
			'hardening'    => $this->hardening(),
			'suspicious_uploads' => empty( $this->settings['scan_uploads'] ) ? null : $this->scan_uploads(),
		);
	}

	public function site_id() {
		$id = trim( (string) ( $this->settings['site_id'] ?? '' ) );
		if ( '' !== $id ) {
			return $id;
		}
		return wp_parse_url( home_url(), PHP_URL_HOST ) ?: home_url();
	}

	private function versions() {
		global $wp_version;
		return array(
			'wp'  => $wp_version,
			'php' => PHP_VERSION,
			'db'  => $GLOBALS['wpdb']->db_version(),
		);
	}

	private function plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$active = (array) get_option( 'active_plugins', array() );
		$out    = array();
		foreach ( get_plugins() as $file => $data ) {
			$out[] = array(
				// Slug = the plugin directory, which matches vulnerability feeds.
				'slug'    => strtok( $file, '/' ),
				'name'    => $data['Name'] ?? $file,
				'version' => $data['Version'] ?? '',
				'active'  => in_array( $file, $active, true ),
			);
		}
		return $out;
	}

	private function themes() {
		$out     = array();
		$current = wp_get_theme();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$out[] = array(
				'slug'    => $slug,
				'name'    => $theme->get( 'Name' ),
				'version' => $theme->get( 'Version' ),
				'active'  => ( $current && $current->get_stylesheet() === $slug ),
			);
		}
		return $out;
	}

	private function admins() {
		$out = array();
		$users = get_users( array( 'role' => 'administrator', 'fields' => array( 'user_login', 'user_email', 'user_registered' ) ) );
		foreach ( $users as $u ) {
			$out[] = array(
				'login'      => $u->user_login,
				'email'      => $u->user_email,
				'registered' => $u->user_registered,
			);
		}
		return $out;
	}

	/** Hardening posture flags central can alert on. */
	private function hardening() {
		return array(
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- reads WordPress core's own filter to report the site's setting.
			'xmlrpc_enabled'   => (bool) apply_filters( 'xmlrpc_enabled', true ),
			'file_edit'        => ! ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ),
			// What WordPress itself is set to do. It defines WP_DEBUG_DISPLAY as true by
			// default, but that only takes effect while WP_DEBUG is on.
			'debug_display'    => (bool) ( defined( 'WP_DEBUG' ) && WP_DEBUG && defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY ),
			'display_errors'   => $this->display_errors(),
			'ssl'              => $this->uses_https(),
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- reads WordPress core's own filter to report the site's setting.
			'auto_update_core' => (bool) apply_filters( 'auto_update_core', true, (object) array() ),
		);
	}

	/**
	 * Whether PHP prints errors into pages, whatever set it (WordPress or
	 * php.ini). Null means not measured: under WP-CLI the setting describes the
	 * terminal, and WordPress switches it off for AJAX, REST, XML-RPC and
	 * installer requests.
	 *
	 * @return bool|null
	 */
	private function display_errors() {
		if ( 'cli' === PHP_SAPI || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return null;
		}
		if ( wp_doing_ajax() || wp_is_json_request() || wp_installing() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return null;
		}
		return $this->ini_on( ini_get( 'display_errors' ) );
	}

	/**
	 * Whether a display_errors value sends errors to the page. Mirrors PHP's own
	 * parsing: on, yes, true, stdout, stderr or a non-zero number. "stderr" only
	 * keeps errors off the page on command-line PHP, which never reaches here.
	 */
	private function ini_on( $value ) {
		$value = strtolower( trim( (string) $value ) );
		return in_array( $value, array( 'on', 'yes', 'true', 'stdout', 'stderr' ), true ) || 0 !== (int) $value;
	}

	/**
	 * Whether the front end and wp-admin are both set to HTTPS. Reads the stored
	 * addresses, because is_ssl() and home_url() follow the request that builds
	 * the report (wp-cron or WP-CLI), which is often plain HTTP behind a proxy.
	 * On multisite this describes the site that builds the report, like the rest
	 * of the report.
	 */
	private function uses_https() {
		$home  = 'https' === strtolower( (string) wp_parse_url( (string) get_option( 'home' ), PHP_URL_SCHEME ) );
		$admin = 'https' === strtolower( (string) wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_SCHEME ) );
		return $home && ( $admin || force_ssl_admin() );
	}

	/** Extensions a web server may run as PHP. */
	const PHP_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'pht', 'phtml', 'phar' );

	/**
	 * Bounded scan of the uploads folder for PHP files containing dynamic
	 * execution tokens. Skips logs guarded by a leading die() or exit, so it
	 * doesn't flood central with false positives.
	 *
	 * "truncated" means the scan is incomplete: it hit a limit, or met a file or
	 * folder it could not read, or a linked folder, which is never followed. An
	 * unreadable folder is skipped and the walk goes on.
	 *
	 * Three limits bound the work, so a large media library cannot make the
	 * scan expensive: PHP-like files read (max_upload_files), files and folders
	 * visited of any kind (max_upload_entries), and elapsed time
	 * (max_scan_seconds). The walk stops at whichever comes first.
	 *
	 * @return array{ scanned:int, truncated:bool, suspicious:string[] }
	 */
	private function scan_uploads() {
		// Wherever WordPress keeps uploads; never assume wp-content/uploads.
		$dir  = wp_get_upload_dir();
		$base = isset( $dir['basedir'] ) ? untrailingslashit( (string) $dir['basedir'] ) : '';
		$max  = max( 100, (int) ( $this->settings['max_upload_files'] ?? 5000 ) );
		// Every file and folder the walk visits counts here, media included.
		$max_entries = max( 100, (int) ( $this->settings['max_upload_entries'] ?? 200000 ) );
		// A stored value that is not a positive number means the default, never "scan nothing".
		$max_seconds = $this->settings['max_scan_seconds'] ?? 10;
		$max_seconds = is_numeric( $max_seconds ) && $max_seconds > 0 ? min( 60, (float) $max_seconds ) : 10;
		$started     = microtime( true );
		$walked      = 0; // files and folders visited

		$suspicious = array();
		$scanned    = 0; // PHP-like files read
		$truncated  = false;

		if ( '' === $base || ! is_dir( $base ) ) {
			return array( 'scanned' => 0, 'truncated' => false, 'suspicious' => array() );
		}
		// A folder that can be listed but not entered (no execute permission) yields
		// names the walk cannot stat: every file would be skipped and read as clean.
		if ( ! self::can_enter( is_readable( $base ), is_executable( $base ) ) ) {
			return array( 'scanned' => 0, 'truncated' => true, 'suspicious' => array() );
		}

		try {
			// SELF_FIRST shows each folder before its contents. A folder that cannot
			// be opened, whatever the reason, is skipped instead of ending the walk,
			// and the iterator remembers that it skipped one.
			$it = new class( new RecursiveDirectoryIterator( $base, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST ) extends RecursiveIteratorIterator {
				/** @var bool */
				public $skipped = false;

				#[\ReturnTypeWillChange]
				public function callGetChildren() {
					try {
						return parent::callGetChildren();
					} catch ( \Exception $e ) {
						$this->skipped = true;
						return new RecursiveArrayIterator( array() );
					}
				}
			};
			foreach ( $it as $file ) {
				// Stop at the visit limit, and look at the clock every 50 entries.
				if ( $walked >= $max_entries || ( 0 === $walked % 50 && microtime( true ) - $started >= $max_seconds ) ) {
					$truncated = true;
					break;
				}
				++$walked;
				if ( $file->isDir() ) {
					// A folder needs both permissions: read to list it, execute to reach its files.
					// A linked folder is not followed (it may lead anywhere), yet a web server
					// may serve what is in it: either way its contents go unchecked.
					if ( $file->isLink() || ! self::can_enter( $file->isReadable(), $file->isExecutable() ) ) {
						$truncated = true; // its contents are skipped, so the scan is incomplete
					}
					continue;
				}
				if ( ! $file->isFile() || ! in_array( strtolower( $file->getExtension() ), self::PHP_EXTENSIONS, true ) ) {
					continue;
				}
				if ( $scanned >= $max ) {
					$truncated = true;
					break;
				}
				++$scanned;
				if ( ! $file->isReadable() ) {
					$truncated = true; // a PHP file we cannot read is unchecked
					continue;
				}
				$path = $file->getPathname();
				// Read a bounded chunk: webshells reveal themselves early, and this
				// avoids slurping a large log file wholesale.
				$head = file_get_contents( $path, false, null, 0, 65536 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file, first 64 KB only.
				if ( false === $head ) {
					$truncated = true;
					continue;
				}
				if ( $this->looks_suspicious( $head ) ) {
					$suspicious[] = str_replace( $base, '…/uploads', $path );
				}
				// Reading files is the slow part, so look at the clock after each one.
				if ( microtime( true ) - $started >= $max_seconds ) {
					$truncated = true;
					break;
				}
			}
			if ( $it->skipped ) {
				$truncated = true;
			}
		} catch ( \Exception $e ) {
			// The uploads folder itself could not be walked. Report what was found
			// and say the scan is incomplete, so the rest of the report still goes out.
			$truncated = true;
		}

		return array(
			'scanned'    => $scanned,
			'truncated'  => $truncated,
			'suspicious' => array_slice( $suspicious, 0, 100 ),
		);
	}

	/**
	 * Whether a folder's contents can be reached: read permission to list it and
	 * execute permission to reach its files. On Windows PHP answers the execute
	 * test for program files only, never for a folder, so read alone decides there.
	 *
	 * @param bool $readable   Result of the read test.
	 * @param bool $executable Result of the execute test.
	 * @return bool
	 */
	private static function can_enter( $readable, $executable ) {
		return $readable && ( '\\' === DIRECTORY_SEPARATOR || $executable );
	}

	/**
	 * True only for a file whose first statement halts and runs nothing:
	 * `<?php die;`, `<?php exit();`, `<?php exit(0); ?>`, `<?php die('msg');`.
	 * The argument may only be a whole number, a single-quoted string, or a
	 * double-quoted string with no variable in it. A function whose name merely
	 * starts with die or exit, or an argument that runs code, is not a guard.
	 *
	 * The quantifiers are possessive so a file padded with whitespace cannot make
	 * the match slow. The statement must end in `;` or `?>` inside the part of
	 * the file that was read: a file cut off mid-statement is not a guard.
	 *
	 * @param string $head Start of the file.
	 * @return bool
	 */
	private static function is_halt_guard( $head ) {
		return 1 === preg_match( '/^[ \t\r\n]*+<\?php[ \t\r\n]++(?:die|exit)[ \t\r\n]*+(?:\([ \t\r\n]*+(?:\'(?:[^\'\\\\]|\\\\.)*+\'|"(?:[^"\\\\$]|\\\\.)*+"|[+-]?[0-9]++)?+[ \t\r\n]*+\))?+[ \t\r\n]*+(?:;|\?>)/is', (string) $head );
	}

	private function looks_suspicious( $content ) {
		// A die()-guarded log (first statement halts execution, e.g. Smush) is
		// benign even though its logged content may mention these tokens.
		if ( self::is_halt_guard( $content ) ) {
			return false;
		}
		foreach ( self::SUSPICIOUS_TOKENS as $token ) {
			if ( false !== strpos( $content, $token ) ) {
				return true;
			}
		}
		return false;
	}
}
