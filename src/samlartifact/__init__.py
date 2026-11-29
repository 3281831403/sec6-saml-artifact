"""Public interface for the sec6-saml-artifact exercise."""

from .artifact import accept_assertion, parse_artifact, verify_response

__all__ = ["parse_artifact", "verify_response", "accept_assertion"]