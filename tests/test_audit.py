from ciphervault import audit


def _seed(db, n=5):
    for i in range(n):
        audit.record(db, "anish", f"action{i}", i % 2 == 0, f"detail {i}")
    db.commit()


def test_chain_verifies(db):
    _seed(db)
    report = audit.verify(db)
    assert report.ok and report.checked == 5 and not report.keyed


def test_edited_row_breaks_chain(db):
    _seed(db)
    target = audit.events(db)[2].id
    db.execute("UPDATE audit_log SET detail = 'nothing to see' WHERE id = ?", (target,))
    db.commit()
    report = audit.verify(db)
    assert not report.ok and report.first_bad_id == target


def test_deleted_row_breaks_chain(db):
    _seed(db)
    ids = sorted(e.id for e in audit.events(db))
    db.execute("DELETE FROM audit_log WHERE id = ?", (ids[1],))
    db.commit()
    assert audit.verify(db).first_bad_id == ids[2]


def test_rebuilt_chain_detected_when_keyed(db, monkeypatch):
    monkeypatch.setenv("CIPHERVAULT_AUDIT_KEY", "server-side-secret")
    _seed(db, 3)
    assert audit.verify(db).ok and audit.verify(db).keyed
    # An attacker without the key recomputes hashes with plain SHA-256 after editing.
    monkeypatch.delenv("CIPHERVAULT_AUDIT_KEY")
    rows = db.fetchall("SELECT id, username, action, success, detail, created_at FROM audit_log ORDER BY id")
    prev = audit.GENESIS
    for rid, u, a, s, d, c in rows:
        h = audit.link_hash(prev, u, a + "-forged", bool(s), d, c)
        db.execute("UPDATE audit_log SET action = ?, prev_hash = ?, hash = ? WHERE id = ?",
                   (a + "-forged", prev, h, rid))
        prev = h
    db.commit()
    monkeypatch.setenv("CIPHERVAULT_AUDIT_KEY", "server-side-secret")
    assert not audit.verify(db).ok


def test_events_filter_and_limit(db):
    _seed(db, 4)
    audit.record(db, "other", "login", True)
    db.commit()
    assert {e.username for e in audit.events(db, "anish")} == {"anish"}
    assert len(audit.events(db, limit=2)) == 2
