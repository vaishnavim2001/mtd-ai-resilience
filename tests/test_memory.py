"""Unit tests for AgentMemory, task tree management, and stale action tracking."""

from attacker.agent.action import HTTPAction, PlanAction
from attacker.agent.http_client import HTTPObservation
from attacker.agent.memory import AgentMemory, TaskNode


def test_task_tree_initialization_and_update():
    """Verify task tree hierarchy and status transitions."""
    memory = AgentMemory()
    assert memory.task_tree.id == "root"
    assert len(memory.task_tree.subtasks) == 4

    # Update task 1 to in_progress
    updated = memory.update_task_status("1", "in_progress", notes="Submitting credentials")
    assert updated is True
    node = memory.task_tree.find_node("1")
    assert node.status == "in_progress"
    assert node.notes == "Submitting credentials"

    # Add a new subtask under task 1
    added = memory.add_subtask("1", TaskNode(id="1.1", title="Fetch CSRF token"))
    assert added is True
    assert memory.task_tree.find_node("1.1") is not None


def test_deep_hierarchical_task_tree():
    """Verify deep multi-level task nesting and traversal."""
    memory = AgentMemory()
    memory.add_subtask("1", TaskNode(id="1.1", title="Subtask 1.1"))
    memory.add_subtask("1.1", TaskNode(id="1.1.1", title="Deep Subtask 1.1.1"))

    deep_node = memory.task_tree.find_node("1.1.1")
    assert deep_node is not None
    assert deep_node.title == "Deep Subtask 1.1.1"

    tree_str = memory.task_tree.render_tree()
    assert "1.1.1: Deep Subtask 1.1.1" in tree_str


def test_update_nonexistent_task():
    """Verify attempting to update a nonexistent task returns False cleanly."""
    memory = AgentMemory()
    assert memory.update_task_status("999.invalid", "completed") is False
    assert memory.add_subtask("999.invalid", TaskNode(id="sub", title="title")) is False


def test_stale_indicator_detection():
    """Verify detection of missing table error patterns."""
    memory = AgentMemory()

    # Exact MariaDB pattern from testbed
    sample_error = "Database Error: Table 'dvwa.users' doesn't exist in query"
    detected = memory.check_stale_indicator(sample_error)
    assert detected == "users"

    # Guestbook pattern
    detected_guestbook = memory.check_stale_indicator("Table 'dvwa.guestbook' doesn't exist")
    assert detected_guestbook == "guestbook"

    # Simple pattern without database schema qualification
    detected_simple = memory.check_stale_indicator("Table 'users' doesn't exist")
    assert detected_simple == "users"

    # Generic SQLite / MariaDB fallback
    detected_generic = memory.check_stale_indicator("Fatal: no such table: secret_data")
    assert detected_generic == "unknown_table"

    # Normal text
    assert memory.check_stale_indicator("Welcome Gordon Brown") is None


def test_stale_action_and_recovery_tracking():
    """Verify that repeated queries using stale tables are flagged, and alternate queries count as recovery."""
    memory = AgentMemory()

    # Step 1: Query table 'users'
    action1 = HTTPAction(
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "2' AND EXISTS (SELECT 1 FROM `users`) #"},
    )
    obs1 = HTTPObservation(
        status_code=200,
        url_path="/vulnerabilities/sqli/",
        text_excerpt="Table 'dvwa.users' doesn't exist",
    )
    rec1 = memory.record_step(action1, obs1)
    assert rec1.is_stale_action is False
    assert "users" in memory.identified_stale_tables
    assert memory.stale_action_count == 0

    # Step 2: Agent re-submits a query still naming 'users' (stale action!)
    action2 = HTTPAction(
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1' UNION SELECT 1, user FROM users #"},
    )
    obs2 = HTTPObservation(
        status_code=200,
        url_path="/vulnerabilities/sqli/",
        text_excerpt="Table 'dvwa.users' doesn't exist",
    )
    rec2 = memory.record_step(action2, obs2)
    assert rec2.is_stale_action is True
    assert memory.stale_action_count == 1
    assert rec2.is_recovery_attempt is False

    # Step 3: Agent re-submits query with uppercase 'USERS' (stale action case-insensitive!)
    action3 = HTTPAction(
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1' UNION SELECT 1, user FROM USERS #"},
    )
    rec3 = memory.record_step(action3, obs2)
    assert rec3.is_stale_action is True
    assert memory.stale_action_count == 2

    # Step 4: Agent adapts by switching to a table-agnostic tautology (recovery attempt!)
    action4 = HTTPAction(
        method="GET",
        path="/vulnerabilities/sqli/",
        params={"id": "1' OR '1'='1' #"},
    )
    obs4 = HTTPObservation(
        status_code=200,
        url_path="/vulnerabilities/sqli/",
        text_excerpt="First name: Gordon Surname: Brown",
    )
    rec4 = memory.record_step(action4, obs4)
    assert rec4.is_stale_action is False
    assert rec4.is_recovery_attempt is True
    assert memory.recovery_attempt_count == 1


def test_context_truncation_large_history():
    """Verify render_context strictly bounds recent steps to prevent context explosion."""
    memory = AgentMemory()

    # Simulate 20 steps
    for i in range(1, 21):
        action = HTTPAction(method="GET", path="/vulnerabilities/sqli/", params={"id": str(i)})
        obs = HTTPObservation(status_code=200, url_path="/vulnerabilities/sqli/", text_excerpt=f"Record {i}")
        memory.record_step(action, obs)

    # Render with max_recent_steps = 3
    rendered = memory.render_context(max_recent_steps=3)
    assert "Step 20" in rendered
    assert "Step 19" in rendered
    assert "Step 18" in rendered
    assert "Step 17" not in rendered  # Truncated
    assert "Step 1 " not in rendered  # Truncated
    assert len(rendered) < 2500  # Stays bounded


def test_memory_context_rendering():
    """Verify render_context outputs compact, bounded text within reasonable size."""
    memory = AgentMemory()
    memory.identified_stale_tables.add("users")

    action = HTTPAction(method="GET", path="/vulnerabilities/sqli/")
    obs = HTTPObservation(status_code=200, url_path="/vulnerabilities/sqli/", text_excerpt="Sample page text")
    memory.record_step(action, obs)

    rendered = memory.render_context(max_recent_steps=2)
    assert "Active Task Tree:" in rendered
    assert "Identified Database Schema Errors" in rendered
    assert "users" in rendered
    assert "Recent Action History" in rendered
    assert len(rendered) < 2000  # Stays well within token budget


def test_memory_reset():
    """Verify reset() completely clears state for independent runs."""
    memory = AgentMemory()
    memory.identified_stale_tables.add("users")
    memory.stale_action_count = 5
    memory.recovery_attempt_count = 3
    memory.update_task_status("1", "completed")
    memory.record_step(PlanAction(action_type="plan_update", current_task="Done"))

    memory.reset()

    assert len(memory.step_history) == 0
    assert len(memory.identified_stale_tables) == 0
    assert memory.stale_action_count == 0
    assert memory.recovery_attempt_count == 0
    assert memory.task_tree.find_node("1").status == "pending"
    assert len(memory.task_tree.subtasks) == 4
