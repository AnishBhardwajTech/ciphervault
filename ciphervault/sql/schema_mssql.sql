-- CipherVault 2.x schema for Microsoft SQL Server.
-- Batches are separated by GO; db.py runs each one in turn.
IF OBJECT_ID('dbo.users', 'U') IS NULL
CREATE TABLE dbo.users (
    id                INT IDENTITY(1,1) PRIMARY KEY,
    username          NVARCHAR(100)  NOT NULL UNIQUE,
    kdf               NVARCHAR(400)  NOT NULL,   -- JSON: algorithm, salt, cost params
    wrapped_dek_nonce VARBINARY(12)  NOT NULL,
    wrapped_dek       VARBINARY(64)  NOT NULL,   -- data key encrypted under the password key
    dek_check_nonce   VARBINARY(12)  NOT NULL,
    dek_check         VARBINARY(64)  NOT NULL,
    key_version       INT            NOT NULL DEFAULT 1,
    totp_nonce        VARBINARY(12)  NULL,
    totp_secret       VARBINARY(128) NULL,       -- encrypted under the data key
    totp_enabled      BIT            NOT NULL DEFAULT 0,
    totp_last_step    BIGINT         NOT NULL DEFAULT 0,
    failed_attempts   INT            NOT NULL DEFAULT 0,
    locked_until      DATETIME2      NULL,
    created_at        DATETIME2      NOT NULL DEFAULT SYSUTCDATETIME()
);
GO
IF OBJECT_ID('dbo.entries', 'U') IS NULL
CREATE TABLE dbo.entries (
    id          INT IDENTITY(1,1) PRIMARY KEY,
    user_id     INT            NOT NULL REFERENCES dbo.users(id) ON DELETE CASCADE,
    name        NVARCHAR(200)  NOT NULL,
    nonce       VARBINARY(12)  NOT NULL,
    ciphertext  VARBINARY(MAX) NOT NULL,
    key_version INT            NOT NULL,
    created_at  DATETIME2      NOT NULL DEFAULT SYSUTCDATETIME(),
    updated_at  DATETIME2      NOT NULL DEFAULT SYSUTCDATETIME(),
    CONSTRAINT uq_entries_user_name UNIQUE (user_id, name)
);
GO
IF OBJECT_ID('dbo.audit_log', 'U') IS NULL
CREATE TABLE dbo.audit_log (
    id         INT IDENTITY(1,1) PRIMARY KEY,
    username   NVARCHAR(100) NOT NULL,
    action     NVARCHAR(50)  NOT NULL,
    success    BIT           NOT NULL,
    detail     NVARCHAR(400) NOT NULL DEFAULT '',
    created_at NVARCHAR(40)  NOT NULL,  -- ISO-8601 text, hashed verbatim into the chain
    prev_hash  CHAR(64)      NOT NULL,
    hash       CHAR(64)      NOT NULL
);
GO
