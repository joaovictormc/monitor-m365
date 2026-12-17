"""Ações auditadas do módulo 2: operação do log do Purview -> ação da tela e rótulo.

Nomes conferidos na lista oficial de atividades auditadas (learn.microsoft.com/purview/audit-log-activities).
FileVersionsAllDeleted não está na página, mas aparece no log real da Barboza; fica junto de
FileVersionsAllRecycled. FolderModified fica de fora: é gerado sozinho quando o conteúdo da pasta muda.
"""

from __future__ import annotations

# ação (filtro da tela) -> {operação: rótulo}
ACTION_OPERATIONS: dict[str, dict[str, str]] = {
    "abriu": {
        "FileAccessed": "Abriu",
        # A Microsoft não repete FileAccessed do mesmo usuário e arquivo por 5 minutos; o uso contínuo
        # (até 3 h) vem como Extended.
        "FileAccessedExtended": "Abriu (uso contínuo)",
        "FilePreviewed": "Visualizou (prévia)",
    },
    "baixou": {
        "FileDownloaded": "Baixou",
        "FileSyncDownloadedFull": "Baixou (sincronização)",
    },
    "editou": {
        "FileModified": "Editou",
        "FileModifiedExtended": "Editou (uso contínuo)",
    },
    "enviou": {
        "FileUploaded": "Enviou",
        "FileSyncUploadedFull": "Enviou (sincronização)",
    },
    "excluiu": {
        "FileRecycled": "Mandou para a lixeira",
        "FileDeleted": "Excluiu",
        "FileDeletedFirstStageRecycleBin": "Excluiu da lixeira",
        "FileDeletedSecondStageRecycleBin": "Excluiu da lixeira (2º estágio)",
        "FileVersionRecycled": "Excluiu uma versão",
        "FileVersionsAllRecycled": "Excluiu todas as versões",
        "FileVersionsAllDeleted": "Excluiu todas as versões",
        "FolderRecycled": "Mandou pasta para a lixeira",
        "FolderDeleted": "Excluiu pasta",
        "FolderDeletedFirstStageRecycleBin": "Excluiu pasta da lixeira",
        "FolderDeletedSecondStageRecycleBin": "Excluiu pasta da lixeira (2º estágio)",
    },
    "moveu": {
        "FileMoved": "Moveu",
        "FileRenamed": "Renomeou",
        "FolderMoved": "Moveu pasta",
        "FolderRenamed": "Renomeou pasta",
    },
    "copiou": {
        "FileCopied": "Copiou",
        "FolderCopied": "Copiou pasta",
    },
    "criou": {
        "FolderCreated": "Criou pasta",
    },
}

ACTION_LABELS: dict[str, str] = {
    "abriu": "Abriu", "baixou": "Baixou", "editou": "Editou", "enviou": "Enviou", "excluiu": "Excluiu",
    "moveu": "Moveu/renomeou", "copiou": "Copiou", "criou": "Criou pasta",
}

ACTIONS: dict[str, tuple[str, ...]] = {action: tuple(ops) for action, ops in ACTION_OPERATIONS.items()}
OPERATION_LABELS: dict[str, str] = {op: label for ops in ACTION_OPERATIONS.values() for op, label in ops.items()}
ACTION_OF: dict[str, str] = {op: action for action, ops in ACTION_OPERATIONS.items() for op in ops}
AUDITED_OPERATIONS: tuple[str, ...] = tuple(OPERATION_LABELS)
# Operações que trazem o destino no auditData (DestinationRelativeUrl / DestinationFileName)
WITH_DESTINATION = frozenset({"FileMoved", "FileRenamed", "FolderMoved", "FolderRenamed", "FileCopied",
                              "FolderCopied"})


def is_folder_operation(operation: str) -> bool:
    return operation.startswith("Folder")
