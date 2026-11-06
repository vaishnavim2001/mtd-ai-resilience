COMPOSE = docker compose -p mtd-testbed

.PHONY: up stop logs status down check-db reset schema-status schema-shuffle schema-reset

SCHEMA = $(COMPOSE) exec -T dvwa php -d auto_prepend_file= /opt/dvwa-schema/manage.php

up:
	$(COMPOSE) up -d --wait --wait-timeout 180

stop:
	$(COMPOSE) stop

logs:
	$(COMPOSE) logs --tail=50 -f

status:
	$(COMPOSE) ps

down:
	$(COMPOSE) down
check-db:
	$(SCHEMA) check

schema-status:
	@$(SCHEMA) status

schema-shuffle:
	@$(SCHEMA) shuffle

schema-reset:
	@$(SCHEMA) reset

reset:
	$(COMPOSE) down --volumes
	$(COMPOSE) up -d --wait --wait-timeout 180
	@echo "Open http://localhost:4280/setup.php and click Create / Reset Database."
	@echo "Then run: make check-db"