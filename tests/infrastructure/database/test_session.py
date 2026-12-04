from app.infrastructure.database import session


def test_get_db_closes_session_after_use(monkeypatch):
    class FakeSession:
        was_closed = False

        def close(self):
            self.was_closed = True

    fake_session = FakeSession()
    monkeypatch.setattr(session, "SessionLocal", lambda: fake_session)
    dependency = session.get_db()

    assert next(dependency) is fake_session
    try:
        next(dependency)
    except StopIteration:
        pass

    assert fake_session.was_closed
