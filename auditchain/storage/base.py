from abc import ABC, abstractmethod

from auditchain.entry import AuditEntry


class BaseStorage(ABC):
    @abstractmethod
    def save(self, entry: AuditEntry) -> None:
        raise NotImplementedError

    @abstractmethod
    def get_all(self) -> list[AuditEntry]:
        raise NotImplementedError

    @abstractmethod
    def get_by_id(self, entry_id: str) -> AuditEntry | None:
        raise NotImplementedError

    @abstractmethod
    def get_by_session(self, session_id: str) -> list[AuditEntry]:
        raise NotImplementedError

    @abstractmethod
    def get_by_event_type(self, event_type: str) -> list[AuditEntry]:
        raise NotImplementedError

    @abstractmethod
    def count(self) -> int:
        raise NotImplementedError

    @abstractmethod
    def clear(self) -> None:
        raise NotImplementedError
