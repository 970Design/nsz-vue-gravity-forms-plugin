<?php
/**
 * Chunked upload handling for GF Headless API.
 *
 * Large files are sent in sequential chunks instead of one multipart request,
 * so no single request has to fit within PHP's post_max_size, a proxy's body
 * limit, or a request timeout:
 *
 *   1. POST /forms/{form_id}/uploads                 -> { upload_id, chunk_size }
 *   2. POST /forms/{form_id}/uploads/{upload_id}?offset=N (raw chunk bytes, repeated)
 *   3. POST /forms/{form_id}/submit with input_{field_id} = upload_id
 *
 * Partial files live in a web-blocked folder under the uploads directory until
 * the submission moves them into the Gravity Forms upload folder. Abandoned
 * uploads are removed by an hourly cleanup event.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class GF_Headless_Chunked_Uploads extends GF_Headless_Base {

	const CLEANUP_HOOK = 'gf_headless_cleanup_chunks';

	const DIR_NAME = 'gf-headless-chunks';

	/** Default chunk size: 5 MB. Lowered automatically to fit post_max_size. */
	const DEFAULT_CHUNK_SIZE = 5242880;

	/** Smallest chunk size the server will hand out: 64 KB. */
	const MIN_CHUNK_SIZE = 65536;

	/** Max file size when the Gravity Forms field has no maxFileSize set: 1 GB. */
	const DEFAULT_MAX_FILE_SIZE = 1073741824;

	/** Unfinished uploads untouched for this long are deleted: 24 hours. */
	const STALE_AFTER = 86400;

	const UPLOAD_ID_PATTERN = '/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/';

	public function __construct() {
		add_action( self::CLEANUP_HOOK, [ $this, 'cleanup_stale_uploads' ] );
		add_action( 'init', [ self::class, 'schedule_cleanup' ] );
	}

	/**
	 * Schedule the hourly cleanup event if it isn't scheduled yet.
	 * Runs on init (not only on activation) so sites that update the plugin
	 * without reactivating it still get the event.
	 */
	public static function schedule_cleanup(): void {
		if ( ! wp_next_scheduled( self::CLEANUP_HOOK ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', self::CLEANUP_HOOK );
		}
	}

	/**
	 * Remove the cleanup event (plugin deactivation).
	 */
	public static function unschedule_cleanup(): void {
		wp_clear_scheduled_hook( self::CLEANUP_HOOK );
	}

	/**
	 * REST: start a chunked upload.
	 *
	 * Params: field_id, file_name, file_size (bytes).
	 *
	 * @param WP_REST_Request $request
	 * @return WP_REST_Response|WP_Error
	 */
	public function init_upload( WP_REST_Request $request ) {
		$form_id   = (int) $request->get_param( 'form_id' );
		$field_id  = absint( $request->get_param( 'field_id' ) );
		$file_name = sanitize_file_name( (string) $request->get_param( 'file_name' ) );
		$file_size = (int) $request->get_param( 'file_size' );

		$field = $this->get_file_field( $form_id, $field_id );

		if ( is_wp_error( $field ) ) {
			return $field;
		}

		if ( $file_name === '' ) {
			return $this->field_error( $field_id, 'invalid_file_name', 'The file name is not valid.' );
		}

		if ( $file_size <= 0 ) {
			return $this->field_error( $field_id, 'invalid_file_size', 'The file is empty.' );
		}

		$max_file_size = $this->get_max_file_size( $field );

		if ( $file_size > $max_file_size ) {
			return $this->field_error(
				$field_id,
				'file_too_large',
				sprintf( 'The file exceeds the maximum size of %s.', size_format( $max_file_size ) )
			);
		}

		if ( ! $this->is_allowed_file_name( $field, $file_name ) ) {
			return $this->field_error( $field_id, 'invalid_file_type', 'File type not allowed.' );
		}

		$dir = $this->get_storage_dir( true );

		if ( is_wp_error( $dir ) ) {
			return $dir;
		}

		$upload_id = wp_generate_uuid4();
		$state     = [
			'upload_id' => $upload_id,
			'form_id'   => $form_id,
			'field_id'  => $field_id,
			'file_name' => $file_name,
			'file_size' => $file_size,
			'created'   => time(),
		];

		if ( file_put_contents( $this->get_part_path( $upload_id ), '' ) === false
			|| file_put_contents( $this->get_state_path( $upload_id ), wp_json_encode( $state ) ) === false
		) {
			$this->discard( $upload_id );
			return new WP_Error( 'upload_init_failed', 'Could not start the upload.', [ 'status' => 500 ] );
		}

		return rest_ensure_response(
			[
				'upload_id'  => $upload_id,
				'chunk_size' => $this->get_chunk_size(),
				'received'   => 0,
			]
		);
	}

	/**
	 * REST: receive one chunk.
	 *
	 * The request body is the raw chunk bytes; the `offset` query param says
	 * where they go. Chunks must arrive in order. Resending a chunk that was
	 * already stored (e.g. after a lost response) is accepted and ignored, so
	 * clients can retry safely. On an offset mismatch the response carries the
	 * server's `received` byte count so the client can resume from there.
	 *
	 * @param WP_REST_Request $request
	 * @return WP_REST_Response|WP_Error
	 */
	public function receive_chunk( WP_REST_Request $request ) {
		$form_id   = (int) $request->get_param( 'form_id' );
		$upload_id = (string) $request->get_param( 'upload_id' );
		$offset    = $request->get_param( 'offset' );

		if ( ! is_numeric( $offset ) || (int) $offset < 0 ) {
			return new WP_Error( 'invalid_offset', 'A non-negative chunk offset is required.', [ 'status' => 400 ] );
		}

		$offset = (int) $offset;
		$state  = $this->load_state( $upload_id );

		if ( is_wp_error( $state ) ) {
			return $state;
		}

		if ( (int) $state['form_id'] !== $form_id ) {
			return new WP_Error( 'upload_not_found', 'Upload not found.', [ 'status' => 404 ] );
		}

		$body   = $request->get_body();
		$length = strlen( $body );

		if ( $length === 0 ) {
			return new WP_Error( 'empty_chunk', 'The chunk is empty.', [ 'status' => 400 ] );
		}

		if ( $length > $this->get_chunk_size() ) {
			return new WP_Error( 'chunk_too_large', 'The chunk exceeds the allowed chunk size.', [ 'status' => 413 ] );
		}

		if ( $offset + $length > (int) $state['file_size'] ) {
			return new WP_Error( 'chunk_out_of_range', 'The chunk goes past the declared file size.', [ 'status' => 400 ] );
		}

		$part_path = $this->get_part_path( $upload_id );
		$handle    = fopen( $part_path, 'c' );

		if ( ! $handle ) {
			return new WP_Error( 'chunk_write_failed', 'Could not store the chunk.', [ 'status' => 500 ] );
		}

		// Serialize writes to the same upload (e.g. a retry racing the original request).
		flock( $handle, LOCK_EX );
		clearstatcache( true, $part_path );
		$received = (int) filesize( $part_path );

		try {
			// Already stored: a retry of a chunk whose response was lost.
			if ( $offset + $length <= $received ) {
				return $this->chunk_response( $upload_id, $received, (int) $state['file_size'] );
			}

			if ( $offset !== $received ) {
				return new WP_Error(
					'offset_mismatch',
					'The chunk offset does not match the bytes received so far.',
					[ 'status' => 409, 'received' => $received ]
				);
			}

			fseek( $handle, $offset );
			$written = fwrite( $handle, $body );
			fflush( $handle );

			if ( $written !== $length ) {
				ftruncate( $handle, $received );
				return new WP_Error( 'chunk_write_failed', 'Could not store the chunk.', [ 'status' => 500 ] );
			}

			return $this->chunk_response( $upload_id, $received + $length, (int) $state['file_size'] );
		} finally {
			flock( $handle, LOCK_UN );
			fclose( $handle );
		}
	}

	/**
	 * Look up a finished upload for a submission.
	 *
	 * @param string $upload_id
	 * @param int    $form_id
	 * @param int    $field_id
	 * @return array|WP_Error State array plus `path` (the assembled file), or an error
	 *                        whose message is safe to show next to the field.
	 */
	public function get_completed_upload( string $upload_id, int $form_id, int $field_id ) {
		$state = $this->load_state( $upload_id );

		if ( is_wp_error( $state ) || (int) $state['form_id'] !== $form_id || (int) $state['field_id'] !== $field_id ) {
			return new WP_Error( 'upload_not_found', 'The uploaded file has expired. Please select it again.' );
		}

		$part_path = $this->get_part_path( $upload_id );
		clearstatcache( true, $part_path );

		if ( ! file_exists( $part_path ) || (int) filesize( $part_path ) !== (int) $state['file_size'] ) {
			return new WP_Error( 'upload_incomplete', 'The file did not finish uploading. Please select it again.' );
		}

		$state['path'] = $part_path;

		return $state;
	}

	/**
	 * Delete an upload's partial file and state.
	 *
	 * @param string $upload_id
	 */
	public function discard( string $upload_id ): void {
		if ( ! $this->is_valid_upload_id( $upload_id ) ) {
			return;
		}

		foreach ( [ $this->get_part_path( $upload_id ), $this->get_state_path( $upload_id ) ] as $path ) {
			if ( file_exists( $path ) ) {
				wp_delete_file( $path );
			}
		}
	}

	/**
	 * Cron: delete uploads with no activity for STALE_AFTER seconds.
	 */
	public function cleanup_stale_uploads(): void {
		$dir = $this->get_storage_dir( false );

		if ( is_wp_error( $dir ) || ! is_dir( $dir ) ) {
			return;
		}

		$cutoff = time() - self::STALE_AFTER;

		foreach ( glob( $dir . '/*.json' ) ?: [] as $state_path ) {
			$upload_id     = basename( $state_path, '.json' );
			$part_path     = $this->get_part_path( $upload_id );
			$last_activity = max(
				(int) filemtime( $state_path ),
				file_exists( $part_path ) ? (int) filemtime( $part_path ) : 0
			);

			if ( $last_activity < $cutoff ) {
				$this->discard( $upload_id );
			}
		}

		// Partial files whose state file is already gone.
		foreach ( glob( $dir . '/*.part' ) ?: [] as $part_path ) {
			$upload_id = basename( $part_path, '.part' );

			if ( ! file_exists( $this->get_state_path( $upload_id ) ) && (int) filemtime( $part_path ) < $cutoff ) {
				wp_delete_file( $part_path );
			}
		}
	}

	/**
	 * Chunk size handed to clients. Kept under post_max_size; filterable for
	 * hosts with a lower proxy body limit (e.g. nginx client_max_body_size).
	 *
	 * @return int Bytes.
	 */
	public function get_chunk_size(): int {
		$size     = self::DEFAULT_CHUNK_SIZE;
		$post_max = wp_convert_hr_to_bytes( (string) ini_get( 'post_max_size' ) );

		// post_max_size of 0 means unlimited. Leave headroom for headers/encoding.
		if ( $post_max > 0 ) {
			$size = min( $size, $post_max - self::MIN_CHUNK_SIZE );
		}

		/**
		 * Filter the chunk size (bytes) used for chunked uploads.
		 *
		 * @param int $size
		 */
		$size = (int) apply_filters( 'gf_headless_chunk_size', $size );

		return max( self::MIN_CHUNK_SIZE, $size );
	}

	/**
	 * Max upload size for a field: the field's own maxFileSize (MB) when set,
	 * otherwise a filterable default. wp_max_upload_size() is deliberately not
	 * used — getting past that limit is the point of chunking.
	 *
	 * @param GF_Field|array $field
	 * @return int Bytes.
	 */
	private function get_max_file_size( $field ): int {
		$max_mb = is_object( $field ) ? ( $field->maxFileSize ?? '' ) : ( $field['maxFileSize'] ?? '' );

		if ( is_numeric( $max_mb ) && (float) $max_mb > 0 ) {
			return (int) ( (float) $max_mb * MB_IN_BYTES );
		}

		/**
		 * Filter the max chunked upload size (bytes) for fields without a maxFileSize.
		 *
		 * @param int            $size
		 * @param GF_Field|array $field
		 */
		return (int) apply_filters( 'gf_headless_chunked_max_file_size', self::DEFAULT_MAX_FILE_SIZE, $field );
	}

	/**
	 * Early extension check so a disallowed file is rejected before any bytes
	 * are sent. The full MIME/content check still runs when the submission
	 * moves the file (wp_handle_sideload).
	 *
	 * @param GF_Field|array $field
	 * @param string         $file_name
	 * @return bool
	 */
	private function is_allowed_file_name( $field, string $file_name ): bool {
		$extension = strtolower( pathinfo( $file_name, PATHINFO_EXTENSION ) );
		$setting   = is_object( $field ) ? ( $field->allowedExtensions ?? '' ) : ( $field['allowedExtensions'] ?? '' );

		if ( ! empty( $setting ) ) {
			$allowed = array_map( 'strtolower', array_map( 'trim', explode( ',', $setting ) ) );

			if ( ! in_array( $extension, $allowed, true ) ) {
				return false;
			}
		}

		$filetype = wp_check_filetype( $file_name, get_allowed_mime_types() );

		return ! empty( $filetype['ext'] );
	}

	/**
	 * Find a file upload field on an active form.
	 *
	 * @param int $form_id
	 * @param int $field_id
	 * @return GF_Field|array|WP_Error
	 */
	private function get_file_field( int $form_id, int $field_id ) {
		if ( ! class_exists( 'GFAPI' ) ) {
			return new WP_Error( 'plugin_missing', 'Gravity Forms is not active', [ 'status' => 500 ] );
		}

		$form = GFAPI::get_form( $form_id );

		if ( ! $form || is_wp_error( $form ) ) {
			return new WP_Error( 'form_not_found', 'Form not found', [ 'status' => 404 ] );
		}

		if ( isset( $form['is_active'] ) && ! $form['is_active'] ) {
			return new WP_Error( 'form_inactive', 'Form is not active', [ 'status' => 403 ] );
		}

		foreach ( $form['fields'] ?? [] as $field ) {
			$current_id   = is_object( $field ) ? $field->id : ( $field['id'] ?? null );
			$current_type = is_object( $field ) ? $field->type : ( $field['type'] ?? '' );

			if ( (int) $current_id === $field_id && $current_type === 'fileupload' ) {
				return $field;
			}
		}

		return new WP_Error( 'field_not_found', 'File upload field not found.', [ 'status' => 404 ] );
	}

	/**
	 * Load an upload's state.
	 *
	 * @param string $upload_id
	 * @return array|WP_Error
	 */
	private function load_state( string $upload_id ) {
		$not_found = new WP_Error( 'upload_not_found', 'Upload not found.', [ 'status' => 404 ] );

		if ( ! $this->is_valid_upload_id( $upload_id ) ) {
			return $not_found;
		}

		$dir = $this->get_storage_dir( false );

		if ( is_wp_error( $dir ) ) {
			return $not_found;
		}

		$state_path = $this->get_state_path( $upload_id );

		if ( ! file_exists( $state_path ) ) {
			return $not_found;
		}

		$state = json_decode( (string) file_get_contents( $state_path ), true );

		if ( ! is_array( $state ) || ! isset( $state['form_id'], $state['field_id'], $state['file_name'], $state['file_size'] ) ) {
			return $not_found;
		}

		return $state;
	}

	/**
	 * Storage folder for partial uploads, blocked from direct web access.
	 *
	 * @param bool $create Create the folder (and its access guards) if missing.
	 * @return string|WP_Error
	 */
	private function get_storage_dir( bool $create ) {
		$uploads = wp_upload_dir( null, false );

		if ( ! empty( $uploads['error'] ) ) {
			return new WP_Error( 'upload_dir_error', 'Could not access the upload directory.', [ 'status' => 500 ] );
		}

		$dir = trailingslashit( $uploads['basedir'] ) . self::DIR_NAME;

		if ( ! $create ) {
			return $dir;
		}

		if ( ! wp_mkdir_p( $dir ) ) {
			return new WP_Error( 'upload_dir_error', 'Could not create the upload directory.', [ 'status' => 500 ] );
		}

		// Apache: deny all. Files also use unguessable UUID names, which is the
		// protection on servers that ignore .htaccess (nginx).
		if ( ! file_exists( $dir . '/.htaccess' ) ) {
			file_put_contents(
				$dir . '/.htaccess',
				"<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tDeny from all\n</IfModule>\n"
			);
		}

		if ( ! file_exists( $dir . '/index.php' ) ) {
			file_put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n" );
		}

		return $dir;
	}

	private function get_part_path( string $upload_id ): string {
		return $this->get_storage_dir( false ) . '/' . $upload_id . '.part';
	}

	private function get_state_path( string $upload_id ): string {
		return $this->get_storage_dir( false ) . '/' . $upload_id . '.json';
	}

	private function is_valid_upload_id( string $upload_id ): bool {
		return (bool) preg_match( self::UPLOAD_ID_PATTERN, $upload_id );
	}

	/**
	 * @param string $upload_id
	 * @param int    $received
	 * @param int    $file_size
	 * @return WP_REST_Response
	 */
	private function chunk_response( string $upload_id, int $received, int $file_size ) {
		return rest_ensure_response(
			[
				'upload_id' => $upload_id,
				'received'  => $received,
				'complete'  => $received === $file_size,
			]
		);
	}

	/**
	 * Error shaped like the submit endpoint's validation errors, so the
	 * frontend can show it next to the field.
	 *
	 * @param int    $field_id
	 * @param string $code
	 * @param string $message
	 * @return WP_Error
	 */
	private function field_error( int $field_id, string $code, string $message ): WP_Error {
		return new WP_Error(
			$code,
			$message,
			[
				'status'              => 400,
				'validation_messages' => [ $field_id => $message ],
			]
		);
	}
}
