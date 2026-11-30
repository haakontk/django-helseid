import logging

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.db import transaction
from requests_oauth2client.tokens import IdToken

from .models import HelseIDProfile
from .utils import HPR_NUMBER_SCOPE

logger = logging.getLogger(__name__)

HPR_NUMBER_CLAIM = "helseid://claims/hpr/hpr_number"


def get_hpr_number(id_token):
    hpr_number = id_token.get_claim(HPR_NUMBER_CLAIM)
    return hpr_number if isinstance(hpr_number, str) and hpr_number else None


class HelseIDBackend(BaseBackend):
    def authenticate(self, request, id_token_payload: IdToken = None):
        if id_token_payload is None:
            return None

        subject = id_token_payload.subject
        if not subject:
            return None

        try:
            profile = HelseIDProfile.objects.select_related("user").get(subject=subject)
        except HelseIDProfile.DoesNotExist:
            user = self._create_user(subject, id_token_payload)
        else:
            user = profile.user
            if self.user_can_authenticate(user):
                self._update_hpr_number(profile, id_token_payload)
        return user if self.user_can_authenticate(user) else None

    def _update_hpr_number(self, profile, id_token_payload):
        """
        HelseID is the source of the HPR number: follow it on every login, and
        clear the number if HelseID no longer returns one. Without the scope,
        HelseID never returns it, and the stored number says nothing about that.
        """
        if HPR_NUMBER_SCOPE not in settings.HELSEID["SCOPE"]:
            return
        hpr_number = get_hpr_number(id_token_payload)
        if profile.hpr_number != hpr_number:
            logger.warning(
                "HPR number %s for user %s",
                "changed" if hpr_number else "removed", profile.user_id,
            )
            profile.hpr_number = hpr_number
            profile.save(update_fields=["hpr_number"])

    def _create_user(self, subject, id_token_payload):
        given_name = id_token_payload.get_claim("given_name") or ""
        middle_name = id_token_payload.get_claim("middle_name") or ""
        family_name = id_token_payload.get_claim("family_name") or ""
        hpr_number = get_hpr_number(id_token_payload)

        first_name = f"{given_name} {middle_name}".strip() if middle_name else given_name

        with transaction.atomic():
            user = get_user_model().objects.create_user(
                username=subject,
                first_name=first_name,
                last_name=family_name,
            )
            HelseIDProfile.objects.create(
                user=user,
                subject=subject,
                hpr_number=hpr_number,
            )
        return user

    def user_can_authenticate(self, user):
        """
        Reject users with is_active=False, as Django's ModelBackend does.
        Custom user models without that attribute are allowed.
        """
        return getattr(user, "is_active", True)

    def get_user(self, user_id):
        User = get_user_model()
        try:
            user = User.objects.get(pk=user_id)
        except User.DoesNotExist:
            return None
        return user if self.user_can_authenticate(user) else None
