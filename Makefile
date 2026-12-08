# Direct local targets
.PHONY: all composer_install php-lint lint lint-fix phpstan phpmd test qa
# Docker-backed targets
.PHONY: docker-build docker-qa docker-up docker-down docker-integration

all: composer_install qa

composer_install:
	composer install

php-lint:
	composer run-script lint:php

lint:
	composer run-script lint

lint-fix:
	composer run-script lint:fix

phpstan:
	composer run-script phpstan

phpmd:
	composer run-script phpmd

test:
	composer run-script test

qa:
	composer run-script qa

docker-build:
	docker compose --profile dev build php-dev

docker-qa:
	docker compose --profile dev run --rm php-dev composer install --no-interaction --prefer-dist
	docker compose --profile dev run --rm php-dev composer qa

docker-up:
	docker compose up -d db wordpress

docker-down:
	docker compose --profile cli --profile dev down -v

docker-integration:
	docker compose up -d db wordpress
	docker compose --profile cli run --rm --entrypoint /bin/sh wpcli /scripts/wp-setup.sh
