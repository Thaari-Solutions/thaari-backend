from fastapi.testclient import TestClient
import pytest

from app.core.config import settings
from app.core.security import create_access_token, hash_password
from app.main import app
from app.repositories.user_repo import (
    BANDARAWELA_BRANCH_ID,
    DEFAULT_SHOP_ID,
    KOTTE_BRANCH_ID,
    user_repo,
)
from app.schemas.auth import UserRole

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_auth_state(monkeypatch):
    # Isolate in-memory state and set a deterministic JWT secret for tests
    user_repo.clear()
    monkeypatch.setattr(settings, "jwt_secret", "test-secret-key-at-least-32-bytes!!")
    yield
    user_repo.clear()


def test_register_customer_success():
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Nimal Perera",
            "phone": "0771234567",
            "email": "nimal@example.com",
            "password": "Strong@Password1",
        },
    )
    assert resp.status_code == 201
    data = resp.json()

    assert data["token_type"] == "bearer"
    assert data["access_token"]
    assert data["user"]["role"] == "CUSTOMER"
    assert data["user"]["referral_code"].startswith("TH-")
    assert "password_hash" not in data["user"]


def test_register_duplicate_email_or_phone_returns_409():
    payload = {
        "full_name": "Nimal Perera",
        "phone": "0771234567",
        "email": "nimal@example.com",
        "password": "Strong@Password1",
    }
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201

    # Same email with a different phone should still conflict
    dup_email = {**payload, "phone": "0779999999"}
    assert client.post("/api/v1/auth/register", json=dup_email).status_code == 409

    # Same phone with a different email should still conflict
    dup_phone = {**payload, "email": "other@example.com"}
    assert client.post("/api/v1/auth/register", json=dup_phone).status_code == 409


def test_register_weak_password_returns_missing_rules():
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Weak Pass",
            "phone": "0771112223",
            "email": "weak@example.com",
            "password": "abc",
        },
    )
    assert resp.status_code == 422
    detail = resp.json()["detail"]
    assert "missing_rules" in detail
    assert len(detail["missing_rules"]) == 4


def test_login_with_email_and_phone():
    client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Saman Silva",
            "phone": "0712223334",
            "email": "saman@example.com",
            "password": "Strong@Password1",
        },
    )

    email_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "saman@example.com", "password": "Strong@Password1"},
    )
    assert email_login.status_code == 200
    assert email_login.json()["access_token"]

    phone_login = client.post(
        "/api/v1/auth/login",
        json={"identifier": "0712223334", "password": "Strong@Password1"},
    )
    assert phone_login.status_code == 200
    assert phone_login.json()["access_token"]


def test_login_lockout_after_five_failed_attempts():
    client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Lock Test",
            "phone": "0755556667",
            "email": "lock@example.com",
            "password": "Strong@Password1",
        },
    )

    # First 4 wrong attempts return generic 401
    for _ in range(4):
        resp = client.post(
            "/api/v1/auth/login",
            json={"identifier": "lock@example.com", "password": "Wrong@Password1"},
        )
        assert resp.status_code == 401

    # 5th wrong attempt triggers the 15-minute lockout
    fifth = client.post(
        "/api/v1/auth/login",
        json={"identifier": "lock@example.com", "password": "Wrong@Password1"},
    )
    assert fifth.status_code == 429

    # Even the correct password is blocked while locked
    blocked = client.post(
        "/api/v1/auth/login",
        json={"identifier": "lock@example.com", "password": "Strong@Password1"},
    )
    assert blocked.status_code == 429


def test_me_endpoint_requires_valid_token():
    assert client.get("/api/v1/auth/me").status_code == 401

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Me User",
            "phone": "0761234567",
            "email": "me@example.com",
            "password": "Strong@Password1",
        },
    )
    token = reg.json()["access_token"]

    me_resp = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert me_resp.status_code == 200
    assert me_resp.json()["email"] == "me@example.com"


def test_tc5_rbac_blocks_cashier_from_creating_products():
    cashier = user_repo.create_user(
        full_name="Kotte Cashier",
        phone="0701111111",
        email="cashier@thaari.com",
        password_hash=hash_password("Staff@1234"),
        role=UserRole.CASHIER,
        shop_id=DEFAULT_SHOP_ID,
        branch_id=KOTTE_BRANCH_ID,
    )
    manager = user_repo.create_user(
        full_name="Kotte Manager",
        phone="0702222222",
        email="manager@thaari.com",
        password_hash=hash_password("Staff@1234"),
        role=UserRole.MANAGER,
        shop_id=DEFAULT_SHOP_ID,
        branch_id=KOTTE_BRANCH_ID,
    )

    cashier_token = create_access_token(
        user_id=cashier.user_id,
        role=cashier.role.value,
        shop_id=cashier.shop_id,
        branch_id=cashier.branch_id,
    )
    manager_token = create_access_token(
        user_id=manager.user_id,
        role=manager.role.value,
        shop_id=manager.shop_id,
        branch_id=manager.branch_id,
    )

    # TC5: CASHIER must receive 403 Forbidden
    cashier_resp = client.post(
        "/api/v1/products/",
        headers={"Authorization": f"Bearer {cashier_token}"},
    )
    assert cashier_resp.status_code == 403

    # MANAGER is allowed
    manager_resp = client.post(
        "/api/v1/products/",
        headers={"Authorization": f"Bearer {manager_token}"},
    )
    assert manager_resp.status_code == 201


def test_cross_branch_isolation():
    cashier = user_repo.create_user(
        full_name="Kotte Cashier",
        phone="0703333333",
        email="kotte.cashier@thaari.com",
        password_hash=hash_password("Staff@1234"),
        role=UserRole.CASHIER,
        shop_id=DEFAULT_SHOP_ID,
        branch_id=KOTTE_BRANCH_ID,
    )
    owner = user_repo.create_user(
        full_name="Shop Owner",
        phone="0704444444",
        email="owner@thaari.com",
        password_hash=hash_password("Staff@1234"),
        role=UserRole.OWNER,
        shop_id=DEFAULT_SHOP_ID,
        branch_id=None,
    )

    cashier_token = create_access_token(
        user_id=cashier.user_id,
        role=cashier.role.value,
        shop_id=cashier.shop_id,
        branch_id=cashier.branch_id,
    )
    owner_token = create_access_token(
        user_id=owner.user_id,
        role=owner.role.value,
        shop_id=owner.shop_id,
        branch_id=None,
    )

    # Kotte cashier can access Kotte, but is blocked from Bandarawela
    assert (
        client.get(
            f"/api/v1/stock/branches/{KOTTE_BRANCH_ID}",
            headers={"Authorization": f"Bearer {cashier_token}"},
        ).status_code
        == 200
    )
    assert (
        client.get(
            f"/api/v1/stock/branches/{BANDARAWELA_BRANCH_ID}",
            headers={"Authorization": f"Bearer {cashier_token}"},
        ).status_code
        == 403
    )

    # Owner can access both branches within the same shop
    assert (
        client.get(
            f"/api/v1/stock/branches/{BANDARAWELA_BRANCH_ID}",
            headers={"Authorization": f"Bearer {owner_token}"},
        ).status_code
        == 200
    )