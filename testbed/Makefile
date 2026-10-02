COMPOSE = docker compose -p mtd-testbed

.PHONY: up stop logs status down check-db reset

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
	$(COMPOSE) exec -T dvwa php -r 'mysqli_report(MYSQLI_REPORT_ERROR | MYSQLI_REPORT_STRICT); $$db = new mysqli("db", "dvwa", "p@ssw0rd", "dvwa"); $$result = $$db->query("SELECT COUNT(*) AS total FROM users"); $$row = $$result->fetch_assoc(); echo "Database reachable; users table contains ".$$row["total"]." rows\n";'

reset:
	$(COMPOSE) down --volumes
	$(COMPOSE) up -d --wait --wait-timeout 180
	@echo "Open http://localhost:4280/setup.php and click Create / Reset Database."
	@echo "Then run: make check-db"