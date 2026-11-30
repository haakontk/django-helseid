from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.db import transaction
from requests_oauth2client.tokens import IdToken

from .models import HelseIDProfile


class HelseIDBackend(BaseBackend):
    def authenticate(self, request, id_token_payload: IdToken = None):
        if id_token_payload is None:
            return None

        subject = id_token_payload.subject
        if not subject:
            return None

        try:
            user = HelseIDProfile.objects.select_related("user").get(subject=subject).user
        except HelseIDProfile.DoesNotExist:
            user = self._create_user(subject, id_token_payload)
        return user if self.user_can_authenticate(user) else None

    def _create_user(self, subject, id_token_payload):
        given_name = id_token_payload.get_claim("given_name") or ""
        middle_name = id_token_payload.get_claim("middle_name") or ""
        family_name = id_token_payload.get_claim("family_name") or ""
        hpr_number = id_token_payload.get_claim("helseid://claims/hpr/hpr_number")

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
