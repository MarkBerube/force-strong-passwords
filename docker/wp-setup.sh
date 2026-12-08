#!/bin/sh
set -eu

WP_PATH="/var/www/html"
PLUGIN_DIR="${WP_PATH}/wp-content/plugins/force-strong-passwords"
DEBUG_LOG="${WP_PATH}/wp-content/debug.log"
WP_URL="http://localhost:${WP_PORT:-8088}"
TIMEOUT=60

echo "Waiting for WordPress core files in ${WP_PATH}..."
elapsed=0
while [ ! -f "${WP_PATH}/wp-load.php" ] || [ ! -f "${WP_PATH}/wp-config.php" ]; do
	if [ "${elapsed}" -ge "${TIMEOUT}" ]; then
		echo "ERROR: Timed out after ${TIMEOUT}s waiting for WordPress core files." >&2
		exit 1
	fi
	sleep 1
	elapsed=$((elapsed + 1))
done
echo "WordPress core files are ready (${elapsed}s)."

echo "Waiting for database connection..."
elapsed=0
while ! php -r '
	mysqli_report(MYSQLI_REPORT_OFF);
	$host = getenv("WORDPRESS_DB_HOST") ?: "db:3306";
	$parts = explode(":", $host, 2);
	$port = isset($parts[1]) ? (int) $parts[1] : 3306;
	$mysqli = @new mysqli(
		$parts[0],
		getenv("WORDPRESS_DB_USER") ?: "wordpress",
		getenv("WORDPRESS_DB_PASSWORD") ?: "wordpress",
		getenv("WORDPRESS_DB_NAME") ?: "wordpress",
		$port
	);
	if ($mysqli->connect_errno) {
		exit(1);
	}
	$mysqli->close();
' 2>/dev/null; do
	if [ "${elapsed}" -ge "${TIMEOUT}" ]; then
		echo "ERROR: Timed out after ${TIMEOUT}s waiting for database readiness." >&2
		exit 1
	fi
	sleep 1
	elapsed=$((elapsed + 1))
done
echo "Database is ready (${elapsed}s)."

if ! wp core is-installed --path="${WP_PATH}" 2>/dev/null; then
	echo "Installing WordPress at ${WP_URL}..."
	wp core install \
		--path="${WP_PATH}" \
		--url="${WP_URL}" \
		--title="Force Strong Passwords Test" \
		--admin_user=admin \
		--admin_password="AdminStrongPass99!" \
		--admin_email=admin@example.com \
		--skip-email
else
	echo "WordPress is already installed."
fi

if [ -f "${DEBUG_LOG}" ]; then
	echo "Clearing existing debug.log..."
	rm -f "${DEBUG_LOG}"
fi

echo "Activating plugin: force-strong-passwords..."
wp plugin activate force-strong-passwords --path="${WP_PATH}"

echo "Running WordPress integration tests..."
wp eval-file "${PLUGIN_DIR}/test/integration/run-wp-integration-tests.php" --path="${WP_PATH}" < /dev/null
