"""Complete detection windows and protect live data during quota maintenance."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import Mock

import detector.engine as engine_module
import pytest
from detector.config import Config
from detector.engine import SEARCH_PAGE_SIZE, Engine


def _config() -> Config:
    return Config("https://unused.invalid", "dummy", "rules/sigma", 60, 15, 120, "", "", 14, 90, 20)


def _hit(i: int, *, source: str = "192.0.2.1", user: str = "admin") -> dict:
    return {
        "_id": str(i),
        "_source": {
            "event": {"action": "ssh_login_failed"},
            "source": {"ip": source},
            "user": {"name": user},
        },
    }


def _client(*pages: list[dict]) -> Mock:
    client = Mock()
    client.search.return_value = {"_scroll_id": "first", "hits": {"hits": pages[0]}}
    client.scroll.side_effect = [
        {"_scroll_id": f"page-{i}", "hits": {"hits": hits}}
        for i, hits in enumerate([*pages[1:], []], 1)
    ]
    return client


def _rule(engine: Engine, stem: str):
    return next(rule for rule in engine.rules if rule.path.stem == stem)


def test_single_event_rule_reads_beyond_first_page_and_clears_latest_context() -> None:
    client = _client([_hit(i) for i in range(500)], [_hit(i) for i in range(500, 512)])
    engine = Engine(_config(), client)
    matches = list(engine._search_matches(_rule(engine, "ssh-root-login")))
    assert len(matches) == 512
    assert matches[-1]["_id"] == "511"
    assert client.search.call_args.kwargs["body"]["size"] == SEARCH_PAGE_SIZE
    assert engine._time_filter()["range"]["@timestamp"] == {"gte": "now-15m", "lte": "now"}
    assert client.search.call_args.kwargs["body"]["sort"] == ["_doc"]
    assert client.search.call_args.kwargs["params"]["allow_partial_search_results"] == "false"
    assert client.scroll.call_count == 2
    client.clear_scroll.assert_called_once_with(body={"scroll_id": ["page-2"]})


def test_aggregation_keeps_groups_beyond_first_500_events() -> None:
    client = _client(
        [_hit(i) for i in range(500)],
        [_hit(i, source="192.0.2.2") for i in range(500, 512)],
    )
    engine = Engine(_config(), client)
    matches = list(engine._search_matches(_rule(engine, "ssh-brute-force")))
    assert {match["_group_key"]: match["_count"] for match in matches} == {
        "admin,192.0.2.1": 500,
        "admin,192.0.2.2": 12,
    }


def test_aggregation_threshold_can_be_crossed_between_pages() -> None:
    client = _client([_hit(i) for i in range(6)], [_hit(i) for i in range(6, 12)])
    engine = Engine(_config(), client)
    [match] = list(engine._search_matches(_rule(engine, "ssh-brute-force")))
    assert match["_count"] == 12


def test_distinct_count_is_exact_across_pages_and_ignores_repeated_users() -> None:
    client = _client(
        [_hit(i, user=f"u{i}") for i in range(4)],
        [_hit(i + 4, user=f"u{i}") for i in range(6)],
    )
    engine = Engine(_config(), client)
    matches = list(engine._search_matches(_rule(engine, "password-spraying")))
    assert len(matches) == 1
    assert matches[0]["_count"] == 6


def test_failed_page_emits_no_partial_alerts_and_releases_context() -> None:
    client = _client([_hit(1)])
    client.scroll.side_effect = RuntimeError("scroll failed")
    engine = Engine(_config(), client)
    with pytest.raises(RuntimeError, match="scroll failed"):
        engine.process_rule(_rule(engine, "ssh-root-login"))
    client.index.assert_not_called()
    client.clear_scroll.assert_called_once_with(body={"scroll_id": ["first"]})


@pytest.mark.parametrize("failure", [{"timed_out": True}, {"_shards": {"failed": 1}}])
def test_partial_search_results_are_rejected(failure: dict) -> None:
    client = _client([_hit(1)])
    client.search.return_value.update(failure)
    engine = Engine(_config(), client)
    with pytest.raises(RuntimeError, match="incomplete"):
        list(engine._search_matches(_rule(engine, "ssh-brute-force")))
    client.clear_scroll.assert_called_once()


def test_nonempty_page_without_context_is_rejected() -> None:
    client = _client([_hit(1)])
    client.search.return_value.pop("_scroll_id")
    engine = Engine(_config(), client)
    with pytest.raises(RuntimeError, match="scroll context"):
        list(engine._search_matches(_rule(engine, "ssh-root-login")))


def test_clear_scroll_failure_does_not_lose_complete_matches(caplog) -> None:
    client = _client([_hit(1)])
    client.clear_scroll.side_effect = RuntimeError("already expired")
    engine = Engine(_config(), client)
    assert len(list(engine._search_matches(_rule(engine, "ssh-root-login")))) == 1
    assert "could not clear detection scroll" in caplog.text


@pytest.fixture
def quota_engine(monkeypatch):
    class FixedDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 11, 6, 0, 5, tzinfo=UTC)

    monkeypatch.setattr(engine_module, "datetime", FixedDatetime)
    client = Mock()
    engine = Engine(_config(), client)

    def run(sizes: dict[str, int]):
        client.indices.stats.return_value = {
            "indices": {
                name: {"total": {"store": {"size_in_bytes": size * 1024**3}}}
                for name, size in sizes.items()
            }
        }
        engine.maintenance()
        return [call.kwargs["index"] for call in client.indices.delete.call_args_list]

    return run


@pytest.mark.parametrize(("cooldown", "expected"), [(120, 120), (3, 15)])
def test_only_expired_cooldown_records_are_removed(cooldown: int, expected: int) -> None:
    client = Mock()
    client.indices.stats.return_value = {"indices": {}}
    Engine(replace(_config(), cooldown_minutes=cooldown), client).maintenance()
    client.delete_by_query.assert_called_once_with(
        index="detector-state",
        body={"query": {"range": {"last_alert": {"lt": f"now-{expected}m"}}}},
        params={"conflicts": "proceed"},
    )


def test_quota_removes_old_log_instead_of_todays_alerts(quota_engine) -> None:
    assert quota_engine({"alerts-2026.11.06": 10, "logs-linux-2026.10.01": 11}) == [
        "logs-linux-2026.10.01"
    ]


def test_quota_orders_dates_across_log_categories(quota_engine) -> None:
    assert quota_engine(
        {"logs-docker-2026.11.01": 7, "logs-linux-2026.10.01": 7, "alerts-2026.11.06": 10}
    ) == ["logs-linux-2026.10.01", "logs-docker-2026.11.01"]


def test_quota_prefers_logs_to_older_alert_history(quota_engine) -> None:
    assert quota_engine(
        {"logs-linux-2026.11.01": 6, "alerts-2026.10.01": 6, "alerts-2026.11.06": 10}
    ) == ["logs-linux-2026.11.01"]


def test_quota_preserves_previous_day_when_lookback_crosses_midnight(quota_engine, caplog) -> None:
    assert quota_engine({"logs-linux-2026.11.05": 15, "alerts-2026.11.06": 6}) == []
    assert "quota still exceeded" in caplog.text


def test_quota_preserves_unknown_names_invalid_dates_and_future_indices(
    quota_engine, caplog
) -> None:
    assert (
        quota_engine(
            {"logs-custom-2026.10.01": 10, "logs-linux-2026.02.31": 10, "alerts-2026.11.07": 10}
        )
        == []
    )
    assert "quota still exceeded" in caplog.text


def test_quota_does_not_delete_within_cap(quota_engine) -> None:
    assert quota_engine({"logs-linux-2026.10.01": 10}) == []


def test_quota_does_not_delete_alert_history_just_for_extra_headroom(quota_engine) -> None:
    assert quota_engine(
        {"logs-linux-2026.11.01": 4, "alerts-2026.10.01": 5, "alerts-2026.11.06": 15}
    ) == ["logs-linux-2026.11.01"]


@pytest.mark.parametrize("cap", [0, -1])
def test_invalid_quota_never_deletes_data(cap: int, caplog) -> None:
    client = Mock()
    client.indices.stats.return_value = {
        "indices": {"logs-linux-2026.10.01": {"total": {"store": {"size_in_bytes": 1024**3}}}}
    }
    engine = Engine(replace(_config(), max_total_index_size_gb=cap), client)
    engine.maintenance()
    client.indices.delete.assert_not_called()
    assert "must be positive" in caplog.text
