"""Experimental adapter for pinned Core 0.7.4, not production code."""
from proton.sso import ProtonSSO


class LabSSO(ProtonSSO):
    def _release_session_lock(self, account_name, new_data):
        try:
            return super()._release_session_lock(account_name, new_data)
        finally:
            if account_name:
                self._session_data_cache.pop(account_name, None)
                lock = self._adv_locks.pop(account_name, None)
                if lock is not None:
                    # Closing this descriptor also releases its flock.
                    lock.close()
