import json

from honeytrap.analyze import analyze


def mk(**kw):
    base = {"timestamp": 1000.0, "service": "http", "src_ip": "1.2.3.4", "src_port": 5}
    base.update(kw)
    return json.dumps(base)


def test_counts_events_and_services():
    lines = [mk(service="http"), mk(service="tcp"), mk(service="http")]
    s = analyze(lines)
    assert s.total_events == 3
    assert s.by_service["http"] == 2
    assert s.by_service["tcp"] == 1


def test_top_sources_usernames_passwords():
    lines = [
        mk(src_ip="1.1.1.1", username="admin", password="admin"),
        mk(src_ip="1.1.1.1", username="admin", password="123456"),
        mk(src_ip="2.2.2.2", username="root", password="admin"),
    ]
    s = analyze(lines)
    assert s.top_sources.most_common(1)[0] == ("1.1.1.1", 2)
    assert s.top_usernames["admin"] == 2
    assert s.top_passwords["admin"] == 2


def test_tracks_time_range():
    s = analyze([mk(timestamp=100.0), mk(timestamp=500.0), mk(timestamp=300.0)])
    assert s.first_seen == 100.0
    assert s.last_seen == 500.0


def test_bad_lines_skipped():
    s = analyze(["not json", "", mk(), "[1,2]"])
    assert s.total_events == 1
