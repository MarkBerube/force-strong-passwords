<?php
/**
 * Unit tests for MB_Password_Validator.
 *
 * @package MB_Force_Strong_Passwords
 * @since   2.1.0
 */

use PHPUnit\Framework\TestCase;

/**
 * Class TestPasswordValidator
 *
 * Tests password strength rules, Unicode handling, and validator filters.
 */
class TestPasswordValidator extends TestCase {
	/**
	 * Resets mocked WordPress state and loads a default common password list before each test.
	 *
	 * @return void
	 */
	protected function setUp(): void {
		MB_FSP_WP_Mock::reset();
		MB_FSP_WP_Mock::set_filesystem( new Mock_WP_File_System( "Password1\nQwerty123\nWelcome123\n" ) );
	}

	/**
	 * Resets mocked WordPress state after each test.
	 *
	 * @return void
	 */
	protected function tearDown(): void {
		MB_FSP_WP_Mock::reset();
	}

	/**
	 * Provides weak passwords that should fail validation.
	 *
	 * @return array<string, array{0: string, 1: string}>
	 */
	public static function provide_weak_passwords(): array {
		return array(
			'empty password'                     => array( '', 'mark' ),
			'too short 4 chars'                  => array( 'not7', 'mark' ),
			'too short 7 chars boundary'         => array( 'Ab1!xyz', 'mark' ),
			'too short 7 multibyte utf8 chars'   => array( 'ÄöüÜ12a', 'mark' ),
			'missing lowercase ascii'            => array( 'ALLCAPS78', 'mark' ),
			'missing lowercase unicode'          => array( 'ÄÖÜ12345', 'mark' ),
			'missing uppercase ascii'            => array( 'nocaps78', 'mark' ),
			'missing uppercase unicode'          => array( 'äöü12345', 'mark' ),
			'missing digit ascii'                => array( 'NoDigitsHere!', 'mark' ),
			'missing digit unicode'              => array( 'ÜbungTest!', 'mark' ),
			'digits only'                        => array( '123456789', 'mark' ),
			'three repeated lowercase chars'     => array( 'aaaB1234', 'mark' ),
			'three repeated digits'              => array( 'Abc11123', 'mark' ),
			'three repeated symbols'             => array( 'Abc!!!12', 'mark' ),
			'three repeated uppercase chars'     => array( 'AAAbc123', 'mark' ),
			'exact username match'               => array( 'MarkAdmin1', 'MarkAdmin1' ),
			'case insensitive username match'    => array( 'MarkAdmin1', 'markadmin1' ),
			'uppercase username match'           => array( 'MarkAdmin1', 'MARKADMIN1' ),
			'common password exact case'         => array( 'Password1', 'mark' ),
			'common password lowercase'          => array( 'password1', 'mark' ),
			'common password uppercase'          => array( 'PASSWORD1', 'mark' ),
			'common password mixed case variant' => array( 'QWERTY123', 'mark' ),
		);
	}

	/**
	 * Provides strong passwords that should pass validation.
	 *
	 * @return array<string, array{0: string, 1: string}>
	 */
	public static function provide_strong_passwords(): array {
		return array(
			'exact 8 char boundary'            => array( 'Abcdef1!', 'mark' ),
			'exact 8 char alphanumeric'        => array( 'Abcd1234', 'mark' ),
			'8 multibyte utf8 chars uppercase' => array( 'Äbcdef1!', 'mark' ),
			'8 multibyte utf8 chars german'    => array( 'Übung123', 'mark' ),
			'unicode accented letters'         => array( 'Éclair99', 'mark' ),
			'unicode only letters and digits'  => array( 'Éé123456', 'mark' ),
			'two repeated lowercase allowed'   => array( 'aaBc1234', 'mark' ),
			'two repeated digits allowed'      => array( 'Abc11234', 'mark' ),
			'two repeated symbols allowed'     => array( 'Abc!!123', 'mark' ),
			'non matching username'            => array( 'Str0ngPass!9', 'markadmin' ),
			'empty username'                   => array( 'Str0ngPass!9', '' ),
			'html tag characters preserved'    => array( '<script>A1', 'mark' ),
			'percent encoding preserved'       => array( 'Pass%20Word1', 'mark' ),
			'single and double quotes allowed' => array( 'Quote"Pass\'1', 'mark' ),
			'backslash allowed'                => array( 'Back\\Slash1', 'mark' ),
			'spaces allowed'                   => array( 'Space Pass 1', 'mark' ),
			'symbols allowed'                  => array( 'Sym!@#$%^&*A1', 'mark' ),
			'long strong password'             => array( 'realGoodPassword123456', 'mark' ),
		);
	}

	/**
	 * Provides invalid values for the mb_fsp_min_length filter.
	 *
	 * @return array<string, array{0: mixed}>
	 */
	public static function provide_invalid_min_lengths(): array {
		return array(
			'zero'         => array( 0 ),
			'negative'     => array( -5 ),
			'non numeric'  => array( 'invalid' ),
			'null'         => array( null ),
			'empty string' => array( '' ),
		);
	}

	/**
	 * Tests that weak passwords are rejected.
	 *
	 * @dataProvider provide_weak_passwords
	 *
	 * @param string $password Password to evaluate.
	 * @param string $username Username to compare against.
	 * @return void
	 */
	public function test_rejects_weak_passwords( string $password, string $username ): void {
		$this->assertFalse( MB_Password_Validator::is_strong( $password, $username ) );
	}

	/**
	 * Tests that strong passwords are accepted.
	 *
	 * @dataProvider provide_strong_passwords
	 *
	 * @param string $password Password to evaluate.
	 * @param string $username Username to compare against.
	 * @return void
	 */
	public function test_accepts_strong_passwords( string $password, string $username ): void {
		$this->assertTrue( MB_Password_Validator::is_strong( $password, $username ) );
	}

	/**
	 * Tests raising the minimum length via the mb_fsp_min_length filter.
	 *
	 * @return void
	 */
	public function test_min_length_filter_raises_minimum_length(): void {
		MB_FSP_WP_Mock::add_filter( 'mb_fsp_min_length', 12 );

		$this->assertFalse( MB_Password_Validator::is_strong( 'Abcdef1234', 'mark' ) );
		$this->assertFalse( MB_Password_Validator::is_strong( 'Abcdef12345', 'mark' ) );
		$this->assertTrue( MB_Password_Validator::is_strong( 'Abcdef123456', 'mark' ) );
	}

	/**
	 * Tests that invalid mb_fsp_min_length values fall back to the default length of 8.
	 *
	 * @dataProvider provide_invalid_min_lengths
	 *
	 * @param mixed $invalid_length Invalid filter value.
	 * @return void
	 */
	public function test_min_length_filter_guards_invalid_values( $invalid_length ): void {
		MB_FSP_WP_Mock::add_filter( 'mb_fsp_min_length', $invalid_length );

		$this->assertFalse( MB_Password_Validator::is_strong( 'Abcdef1', 'mark' ) );
		$this->assertTrue( MB_Password_Validator::is_strong( 'Abcdef12', 'mark' ) );
	}

	/**
	 * Tests overriding the validation result via the mb_fsp_is_strong_password filter.
	 *
	 * @return void
	 */
	public function test_is_strong_password_filter_can_override_result(): void {
		$captured = array();

		MB_FSP_WP_Mock::add_filter(
			'mb_fsp_is_strong_password',
			static function ( bool $is_strong, string $password, string $username ) use ( &$captured ): bool {
				$captured = array( $is_strong, $password, $username );

				return true;
			}
		);

		$this->assertTrue( MB_Password_Validator::is_strong( 'weak', 'alice' ) );
		$this->assertSame( array( false, 'weak', 'alice' ), $captured );

		MB_FSP_WP_Mock::add_filter( 'mb_fsp_is_strong_password', false );

		$this->assertFalse( MB_Password_Validator::is_strong( 'Str0ngPass!9', 'alice' ) );
	}
}
