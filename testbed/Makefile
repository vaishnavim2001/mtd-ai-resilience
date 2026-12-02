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
MODE ?= none
INTERVAL ?= 10
INTERVAL_MIN ?=
INTERVAL_MAX ?=
COOLDOWN ?= 10
DEFENSE = $(COMPOSE) exec -T --user www-data dvwa php -d auto_prepend_file= /opt/dvwa-schema/defense-manage.php

.PHONY: defense-set defense-status defense-tick defense-events
defense-set:
	@if [ -n "$(INTERVAL_MIN)" ] && [ -n "$(INTERVAL_MAX)" ]; then \
		$(DEFENSE) configure $(MODE) $(INTERVAL_MIN) $(INTERVAL_MAX) $(COOLDOWN); \
	else \
		$(DEFENSE) configure $(MODE) $(INTERVAL) $(COOLDOWN); \
	fi

defense-status:
	@$(DEFENSE) status

defense-tick:
	@$(DEFENSE) tick

defense-events:
	@$(DEFENSE) events
