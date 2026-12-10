"""SSO (Single Sign-On) configuration endpoints (/api/sso).

Supports OIDC and SAML providers for enterprise authentication.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Organization, SSOConfiguration, User
from app.rbac import Permission, require_permission
from app.schemas import (
    SSOConfigurationCreate,
    SSOConfigurationOut,
    SSOConfigurationUpdate,
    SSOLoginCallback,
    SSOLoginInitiate,
)
from app.security import get_current_user, record_audit_log

router = APIRouter(prefix="/sso", tags=["sso"])


def _to_sso_out(config: SSOConfiguration) -> SSOConfigurationOut:
    return SSOConfigurationOut(
        id=config.id,
        organization_id=config.organization_id,
        provider=config.provider,
        config=config.config,
        is_enabled=config.is_enabled,
        attribute_mapping=config.attribute_mapping,
        created_at=config.created_at,
        updated_at=config.updated_at,
    )


@router.get("/organization/{organization_id}", response_model=Optional[SSOConfigurationOut])
def get_sso_configuration(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Optional[SSOConfigurationOut]:
    """Get the SSO configuration for an organization."""
    require_permission(db, current_user, organization_id, Permission.SSO_VIEW)

    config = db.query(SSOConfiguration).filter(
        SSOConfiguration.organization_id == organization_id
    ).first()
    if not config:
        return None
    return _to_sso_out(config)


@router.post("/organization/{organization_id}", response_model=SSOConfigurationOut, status_code=status.HTTP_201_CREATED)
def create_sso_configuration(
    organization_id: str,
    payload: SSOConfigurationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SSOConfigurationOut:
    """Create or update SSO configuration for an organization."""
    require_permission(db, current_user, organization_id, Permission.SSO_CONFIGURE)

    org = db.get(Organization, organization_id)
    if not org:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found.")

    # Check if config already exists
    existing = db.query(SSOConfiguration).filter(
        SSOConfiguration.organization_id == organization_id
    ).first()
    if existing:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="SSO configuration already exists. Use PATCH to update.")

    config = SSOConfiguration(
        organization_id=organization_id,
        provider=payload.provider,
        config=payload.config,
        is_enabled=payload.is_enabled,
        attribute_mapping=payload.attribute_mapping,
    )
    db.add(config)
    db.flush()

    record_audit_log(db, current_user.id, "sso.configured", "sso_configuration", config.id,
                     {"provider": payload.provider, "enabled": payload.is_enabled})
    db.commit()
    db.refresh(config)

    return _to_sso_out(config)


@router.patch("/organization/{organization_id}", response_model=SSOConfigurationOut)
def update_sso_configuration(
    organization_id: str,
    payload: SSOConfigurationUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> SSOConfigurationOut:
    """Update SSO configuration."""
    require_permission(db, current_user, organization_id, Permission.SSO_CONFIGURE)

    config = db.query(SSOConfiguration).filter(
        SSOConfiguration.organization_id == organization_id
    ).first()
    if not config:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SSO configuration not found.")

    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(config, field, value)

    record_audit_log(db, current_user.id, "sso.updated", "sso_configuration", config.id, update_data)
    db.commit()
    db.refresh(config)

    return _to_sso_out(config)


@router.delete("/organization/{organization_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_sso_configuration(
    organization_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Delete SSO configuration."""
    require_permission(db, current_user, organization_id, Permission.SSO_CONFIGURE)

    config = db.query(SSOConfiguration).filter(
        SSOConfiguration.organization_id == organization_id
    ).first()
    if not config:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="SSO configuration not found.")

    record_audit_log(db, current_user.id, "sso.deleted", "sso_configuration", config.id,
                     {"provider": config.provider})
    db.delete(config)
    db.commit()


# --- SSO Authentication Flow Endpoints ---

@router.post("/login/initiate")
def initiate_sso_login(
    payload: SSOLoginInitiate,
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    """Initiate SSO login flow. Returns authorization URL and state."""
    # In a real implementation, this would:
    # 1. Find organization by domain or identifier
    # 2. Load SSO configuration
    # 3. Generate OIDC/SAML auth request
    # 4. Store state in session/redis
    # 5. Return redirect URL

    # For now, return a mock response
    if payload.provider == "oidc":
        return {
            "authorization_url": "https://example.okta.com/oauth2/v1/authorize?client_id=...&redirect_uri=...&response_type=code&scope=openid%20profile%20email&state=...",
            "state": "mock-state-token",
        }
    elif payload.provider == "saml":
        return {
            "authorization_url": "https://example.okta.com/app/.../sso/saml",
            "state": "mock-saml-state",
        }
    else:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unsupported SSO provider")


@router.post("/login/callback")
def sso_login_callback(
    payload: SSOLoginCallback,
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    """Handle SSO callback and create/login user."""
    # In a real implementation, this would:
    # 1. Verify state parameter
    # 2. Exchange code for tokens (OIDC) or validate SAML assertion
    # 3. Extract user info from ID token or SAML assertion
    # 4. Map attributes using organization's attribute_mapping
    # 5. Find or create user
    # 6. Create session/JWT token

    # For now, return a mock response
    return {
        "access_token": "mock-jwt-token",
        "token_type": "bearer",
        "message": "SSO login successful. In production, this would return a real JWT.",
    }


@router.get("/providers")
def list_sso_providers() -> Dict[str, Dict[str, Any]]:
    """List supported SSO providers and their configuration schemas."""
    return {
        "oidc": {
            "name": "OpenID Connect",
            "description": "Generic OIDC provider (Okta, Auth0, Azure AD, Google, etc.)",
            "config_schema": {
                "issuer_url": {"type": "string", "description": "OIDC issuer URL (e.g., https://example.okta.com)"},
                "client_id": {"type": "string", "description": "OAuth2 client ID"},
                "client_secret": {"type": "string", "description": "OAuth2 client secret", "sensitive": True},
                "scopes": {"type": "array", "items": {"type": "string"}, "default": ["openid", "profile", "email"]},
                "pkce": {"type": "boolean", "default": True},
            },
            "attribute_mapping_defaults": {
                "email": "email",
                "full_name": "name",
                "given_name": "given_name",
                "family_name": "family_name",
                "groups": "groups",
            },
        },
        "saml": {
            "name": "SAML 2.0",
            "description": "SAML 2.0 Identity Provider (Okta, Azure AD, PingIdentity, etc.)",
            "config_schema": {
                "entity_id": {"type": "string", "description": "IdP Entity ID"},
                "sso_url": {"type": "string", "description": "IdP Single Sign-On URL"},
                "slo_url": {"type": "string", "description": "IdP Single Logout URL (optional)"},
                "x509_cert": {"type": "string", "description": "IdP X.509 Certificate"},
                "sp_entity_id": {"type": "string", "description": "Service Provider Entity ID (this app)"},
                "sp_acs_url": {"type": "string", "description": "Assertion Consumer Service URL"},
                "sp_x509_cert": {"type": "string", "description": "SP X.509 Certificate (optional)"},
                "sp_private_key": {"type": "string", "description": "SP Private Key (optional)", "sensitive": True},
            },
            "attribute_mapping_defaults": {
                "email": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
                "full_name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name",
                "given_name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname",
                "family_name": "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname",
                "groups": "http://schemas.xmlsoap.org/claims/Group",
            },
        },
    }