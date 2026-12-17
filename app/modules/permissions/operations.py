"""Operações do log de auditoria lidas pelo módulo 3, com rótulos e categorias.

Nomes conferidos na lista oficial de atividades auditadas do Purview (seções "Sharing and access request
activities" e "Site permissions activities"), mais SharingLinkCreated, que não está na lista, mas aparece no log
real da Barboza. Os eventos de uso de link (*Used) ficam de fora: são acessos, não mudanças de permissão.
"""

from __future__ import annotations

CATEGORY_LABELS: dict[str, str] = {
    "acesso": "Acesso concedido ou removido",
    "link": "Link de compartilhamento",
    "convite": "Convite e pedido de acesso",
    "heranca": "Herança de permissão",
    "grupo_sp": "Grupo do SharePoint",
    "site": "Configuração do site",
}

CATEGORY_OPERATIONS: dict[str, dict[str, str]] = {
    "acesso": {
        "SharingSet": "Concedeu acesso",
        "SharingRevoked": "Removeu acesso",
    },
    "link": {
        "SharingLinkCreated": "Criou link",
        "SecureLinkCreated": "Criou link para pessoas específicas",
        "SecureLinkDeleted": "Apagou link para pessoas específicas",
        "AddedToSecureLink": "Incluiu pessoa em link",
        "RemovedFromSecureLink": "Tirou pessoa de link",
        "CompanyLinkCreated": "Criou link para a organização",
        "CompanyLinkRemoved": "Apagou link para a organização",
        "AnonymousLinkCreated": "Criou link para qualquer pessoa",
        "AnonymousLinkUpdated": "Alterou link para qualquer pessoa",
        "AnonymousLinkRemoved": "Apagou link para qualquer pessoa",
    },
    "convite": {
        "SharingInvitationCreated": "Convidou",
        "SharingInvitationUpdated": "Alterou convite",
        "SharingInvitationRevoked": "Cancelou convite",
        "SharingInvitationAccepted": "Convite aceito",
        "SharingInvitationBlocked": "Convite bloqueado",
        "AccessRequestCreated": "Pediu acesso",
        "AccessRequestAccepted": "Pedido de acesso aceito",
        "AccessRequestDenied": "Pedido de acesso negado",
        "AccessRequestUpdated": "Pedido de acesso alterado",
    },
    "heranca": {
        "SharingInheritanceBroken": "Separou as permissões",
        "SharingInheritanceReset": "Voltou a herdar permissões",
        "PermissionLevelsInheritanceBroken": "Separou os níveis de permissão",
    },
    "grupo_sp": {
        "AddedToGroup": "Incluiu no grupo",
        "RemovedFromGroup": "Tirou do grupo",
        "GroupAdded": "Criou grupo",
        "GroupRemoved": "Apagou grupo",
        "GroupUpdated": "Alterou grupo",
    },
    "site": {
        "PermissionLevelAdded": "Criou nível de permissão",
        "PermissionLevelModified": "Alterou nível de permissão",
        "PermissionLevelRemoved": "Apagou nível de permissão",
        "SiteCollectionAdminAdded": "Incluiu administrador do site",
        "SiteCollectionAdminRemoved": "Tirou administrador do site",
        "WebMembersCanShareModified": "Alterou quem pode compartilhar",
        "WebRequestAccessModified": "Alterou pedidos de acesso",
        "SharingPolicyChanged": "Alterou a política de compartilhamento",
    },
}

OPERATION_LABELS: dict[str, str] = {op: label for ops in CATEGORY_OPERATIONS.values() for op, label in ops.items()}
CATEGORY_OF: dict[str, str] = {op: cat for cat, ops in CATEGORY_OPERATIONS.items() for op in ops}
PERMISSION_OPERATIONS: tuple[str, ...] = tuple(OPERATION_LABELS)
CATEGORIES: tuple[str, ...] = tuple(CATEGORY_LABELS)

# Tipos de registro do log: compartilhamento (SharePointSharingOperation) e o restante das ações do
# SharePoint, onde ficam herança, grupos do SharePoint e configurações do site (SharePoint).
PERMISSION_RECORD_TYPES: tuple[str, ...] = ("SharePointSharingOperation", "SharePoint")

LINK_CREATED = frozenset({"SharingLinkCreated", "SecureLinkCreated", "CompanyLinkCreated", "AnonymousLinkCreated"})
LINK_REMOVED = frozenset({"SecureLinkDeleted", "CompanyLinkRemoved", "AnonymousLinkRemoved"})

LINK_KIND_LABELS: dict[str, str] = {
    "SharingLinkCreated": "Link",
    "SecureLinkCreated": "Link para pessoas específicas",
    "CompanyLinkCreated": "Link para a organização",
    "AnonymousLinkCreated": "Link para qualquer pessoa",
}

ITEM_TYPE_LABELS: dict[str, str] = {
    "File": "Arquivo",
    "Folder": "Pasta",
    "DocumentLibrary": "Biblioteca",
    "Web": "Site",
    "Site": "Site",
}

TARGET_TYPE_LABELS: dict[str, str] = {
    "Member": "Pessoa",
    "SharePointGroup": "Grupo do SharePoint",
    "SecurityGroup": "Grupo do Entra",
    "Guest": "Convidado",
}

GROUP_KIND_LABELS: dict[str, str] = {
    "m365": "Grupo do Microsoft 365",
    "security": "Grupo de segurança",
    "mail_security": "Segurança com e-mail",
    "distribution": "Lista de distribuição",
}

MEMBER_TYPE_LABELS: dict[str, str] = {"user": "Pessoa", "group": "Grupo", "device": "Dispositivo", "other": "Outro"}

# Acessos atuais de um item (GET .../permissions, com o token delegado do técnico)
PERMISSION_KIND_LABELS: dict[str, str] = {
    "link": "Link",
    "user": "Pessoa",
    "group": "Grupo do Microsoft 365",
    "site_group": "Grupo do SharePoint",
    "site_user": "Pessoa (SharePoint)",
    "invite": "Convite",
    "other": "Outro",
}
ROLE_LABELS: dict[str, str] = {"read": "Leitura", "write": "Edição", "owner": "Controle total"}
LINK_SCOPE_LABELS: dict[str, str] = {
    "anonymous": "qualquer pessoa com o link",
    "organization": "pessoas da organização",
    "users": "pessoas específicas",
    "existingAccess": "quem já tem acesso",
}
LINK_TYPE_LABELS: dict[str, str] = {
    "view": "leitura", "edit": "edição", "review": "revisão", "embed": "incorporado",
    "blocksDownload": "leitura sem download", "createOnly": "só envio",
}
