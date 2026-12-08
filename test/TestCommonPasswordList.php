<?php
/**
 * Unit tests for MB_Common_Password_List.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.1.0
 */

use PHPUnit\Framework\TestCase;

/**
 * Class TestCommonPasswordList
 *
 * Tests common password loading, normalization, caching, and filesystem fallback behavior.
 */
class TestCommonPasswordList extends TestCase {
	/**
	 * Paths to temporary files created during tests.
	 *
	 * @var array<int, string>
	 */
	private $temp_files = array();

	/**
	 * Resets mocked WordPress state before each test.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		MB_FSP_WP_Mock::reset();
	}

	/**
	 * Removes temporary files and resets mocked WordPress state after each test.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		foreach ( $this->temp_files as $path ) {
			if ( file_exists( $path ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.unlink_unlink -- Removing temporary unit test fixture file.
				unlink( $path );
			}
		}

		$this->temp_files = array();
		MB_FSP_WP_Mock::reset();
	}

	/**
	 * Creates a temporary fixture file in the system temp directory.
	 *
	 * @param string $contents File contents to write.
	 * @return string
	 */
	private function create_temp_file( string $contents ): string {
		$path = tempnam( sys_get_temp_dir(), 'mb_fsp_' );
		$this->assertNotFalse( $path );

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Creating temporary unit test fixture file.
		file_put_contents( $path, $contents );
		$this->temp_files[] = $path;

		return $path;
	}

	/**
	 * Tests loading passwords via WP_Filesystem with mixed line endings, blanks, and header lines.
	 *
	 * @return void
	 */
	public function test_loads_passwords_with_mixed_line_endings_and_skips_headers(): void {
		$contents = "*** NCSC Top 100k ***\r\n"
			. "-- Generated header\n"
			. "\n"
			. "   \r\n"
			. "  Password1  \r\n"
			. "Qwerty123\n"
			. "LetMeIn99\r"
			. "Admin2024\n";

		MB_FSP_WP_Mock::set_filesystem( new Mock_WP_File_System( $contents ) );

		$this->assertSame(
			array( 'password1', 'qwerty123', 'letmein99', 'admin2024' ),
			MB_Common_Password_List::get_passwords()
		);
	}

	/**
	 * Tests case-insensitive membership checks via contains().
	 *
	 * @return void
	 */
	public function test_contains_performs_case_insensitive_lookup(): void {
		MB_FSP_WP_Mock::set_filesystem( new Mock_WP_File_System( "Password1\nWelcome2024\n" ) );

		$this->assertTrue( MB_Common_Password_List::contains( 'password1' ) );
		$this->assertTrue( MB_Common_Password_List::contains( 'PASSWORD1' ) );
		$this->assertTrue( MB_Common_Password_List::contains( 'Password1' ) );
		$this->assertTrue( MB_Common_Password_List::contains( 'WELCOME2024' ) );
		$this->assertFalse( MB_Common_Password_List::contains( 'Str0ng!Unique99' ) );
		$this->assertFalse( MB_Common_Password_List::contains( '' ) );
	}

	/**
	 * Tests in-memory static caching and cache invalidation via reset_cache().
	 *
	 * @return void
	 */
	public function test_caches_loaded_list_and_reset_cache_forces_reload(): void {
		$filesystem = new Mock_WP_File_System( "password1\n" );
		MB_FSP_WP_Mock::set_filesystem( $filesystem );

		$this->assertTrue( MB_Common_Password_List::contains( 'password1' ) );
		$this->assertFalse( MB_Common_Password_List::contains( 'newcommon1' ) );
		$this->assertSame( array( 'password1' ), MB_Common_Password_List::get_passwords() );
		$this->assertSame( 1, $filesystem->read_count );

		$filesystem->contents = "newcommon1\n";

		$this->assertTrue( MB_Common_Password_List::contains( 'password1' ) );
		$this->assertFalse( MB_Common_Password_List::contains( 'newcommon1' ) );
		$this->assertSame( 1, $filesystem->read_count );

		MB_Common_Password_List::reset_cache();

		$this->assertFalse( MB_Common_Password_List::contains( 'password1' ) );
		$this->assertTrue( MB_Common_Password_List::contains( 'newcommon1' ) );
		$this->assertSame( 2, $filesystem->read_count );
	}

	/**
	 * Tests that a missing password file yields an empty list and false lookups.
	 *
	 * @return void
	 */
	public function test_missing_file_returns_empty_list_and_false_contains(): void {
		$filesystem = new Mock_WP_File_System( "password1\n", false );
		MB_FSP_WP_Mock::set_filesystem( $filesystem );

		$this->assertSame( array(), MB_Common_Password_List::get_passwords() );
		$this->assertFalse( MB_Common_Password_List::contains( 'password1' ) );
		$this->assertSame( 0, $filesystem->read_count );
	}

	/**
	 * Tests local file_get_contents() fallback when $wp_filesystem is null.
	 *
	 * @return void
	 */
	public function test_falls_back_to_local_file_when_wp_filesystem_is_null(): void {
		$temp_file = $this->create_temp_file( "*** Header ***\r\n-- Comment\n\nFallbackPass1\r\nLocalCommon2\n" );
		MB_FSP_WP_Mock::set_filesystem( null );

		$this->assertSame(
			array( 'fallbackpass1', 'localcommon2' ),
			MB_Common_Password_List::get_passwords( $temp_file )
		);
		$this->assertTrue( MB_Common_Password_List::contains( 'FALLBACKPASS1', $temp_file ) );
		$this->assertFalse( MB_Common_Password_List::contains( 'NotInTempList9', $temp_file ) );
	}

	/**
	 * Tests local file_get_contents() fallback when $wp_filesystem has a WP_Error.
	 *
	 * @return void
	 */
	public function test_falls_back_to_local_file_when_wp_filesystem_has_wp_error(): void {
		$temp_file  = $this->create_temp_file( "ErrorFallback1\n" );
		$filesystem = new Mock_WP_File_System(
			"IgnoredFromFs1\n",
			true,
			new WP_Error( 'fs_error', 'Unable to connect to filesystem.' )
		);
		MB_FSP_WP_Mock::set_filesystem( $filesystem );

		$this->assertTrue( MB_Common_Password_List::contains( 'errorfallback1', $temp_file ) );
		$this->assertFalse( MB_Common_Password_List::contains( 'ignoredfromfs1', $temp_file ) );
		$this->assertSame( 0, $filesystem->read_count );
	}

	/**
	 * Tests that MB_Strong_Password_Manager::fetch_common_password_list() delegates properly.
	 *
	 * @return void
	 */
	public function test_manager_fetch_common_password_list_delegates_to_list(): void {
		MB_FSP_WP_Mock::set_filesystem( new Mock_WP_File_System( "CommonOne1\nCommonTwo2\n" ) );

		$this->assertSame(
			array( 'commonone1', 'commontwo2' ),
			MB_Strong_Password_Manager::fetch_common_password_list()
		);
	}
}
