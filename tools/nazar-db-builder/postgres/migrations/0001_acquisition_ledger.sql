-- Ergenekon acquisition metadata ledger, migration 0001.
-- Ergenekon edinim metadata defteri, migration 0001.
--
-- This migration stores no provider response, malware sample, collector envelope,
-- object-store URL, object-store path, or credential. It stores only bounded
-- metadata, content identities, opaque object handles, and a tamper-evident chain.
--
-- Bu migration provider yaniti, zararli ornegi, toplayici zarfi, nesne-deposu URL'si,
-- nesne-deposu yolu veya kimlik bilgisi saklamaz. Yalnizca sinirli metadata, icerik
-- kimlikleri, opak nesne tutamaklari ve kurcalamaya karsi belirgin bir zincir saklar.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

CREATE SCHEMA ergenekon_acquisition;

COMMENT ON SCHEMA ergenekon_acquisition IS
    'Append-only acquisition metadata and per-collector stream ledger; no object bytes or credentials. / Append-only edinim metadatasi ve toplayici bazli akis defteri; nesne bayti veya kimlik bilgisi icermez.';

CREATE DOMAIN ergenekon_acquisition.sha256_hex AS text
    COLLATE "C"
    CONSTRAINT sha256_hex_is_canonical
    CHECK (
        octet_length(VALUE) = 64
        AND VALUE ~ '^[0-9a-f]{64}$'
    );

CREATE DOMAIN ergenekon_acquisition.ed25519_signature_hex AS text
    COLLATE "C"
    CONSTRAINT ed25519_signature_hex_is_canonical
    CHECK (
        octet_length(VALUE) = 128
        AND VALUE ~ '^[0-9a-f]{128}$'
    );

-- Opaque identifiers deliberately exclude slash, backslash, colon, percent,
-- whitespace, query, and fragment characters. They are handles, never URLs/paths.
-- Opak kimlikler bilerek yol ve URL karakterlerini kabul etmez; yalniz tutamaktir.
CREATE DOMAIN ergenekon_acquisition.opaque_id AS text
    COLLATE "C"
    CONSTRAINT opaque_id_is_bounded_ascii
    CHECK (
        octet_length(VALUE) BETWEEN 1 AND 160
        AND VALUE ~ '^[A-Za-z0-9._-]+$'
        AND VALUE NOT IN ('.', '..')
    );

CREATE TABLE ergenekon_acquisition.raw_blob (
    blob_id uuid PRIMARY KEY,
    sha256 ergenekon_acquisition.sha256_hex NOT NULL UNIQUE,
    byte_length bigint NOT NULL
        CONSTRAINT raw_blob_byte_length_is_nonnegative CHECK (byte_length >= 0),
    content_kind ergenekon_acquisition.opaque_id NOT NULL
        CONSTRAINT raw_blob_content_kind_is_known
        CHECK (
            content_kind IN (
                'provider_payload',
                'collector_envelope',
                'verified_acquisition_receipt'
            )
        ),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

COMMENT ON TABLE ergenekon_acquisition.raw_blob IS
    'Content identity and size only; the bytes remain in immutable object storage. / Yalniz icerik kimligi ve boyutu; baytlar degismez nesne deposunda kalir.';

CREATE TABLE ergenekon_acquisition.object_replica (
    replica_id uuid PRIMARY KEY,
    blob_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.raw_blob (blob_id) ON DELETE RESTRICT,
    store_id ergenekon_acquisition.opaque_id NOT NULL,
    object_id ergenekon_acquisition.opaque_id NOT NULL,
    version_id ergenekon_acquisition.opaque_id NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT object_replica_identity_is_unique
        UNIQUE (store_id, object_id, version_id)
);

COMMENT ON TABLE ergenekon_acquisition.object_replica IS
    'Internally issued opaque immutable-object handle; never copy provider bucket, key, version, path, URL, or secret values. / Sistem icinde uretilen opak degismez-nesne tutamagi; provider bucket, key, version, yol, URL veya secret degerlerini kopyalamayin.';

CREATE TABLE ergenekon_acquisition.object_verification (
    verification_id uuid PRIMARY KEY,
    replica_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.object_replica (replica_id) ON DELETE RESTRICT,
    outcome text COLLATE "C" NOT NULL
        CONSTRAINT object_verification_outcome_is_known
        CHECK (outcome IN ('verified', 'rejected')),
    observed_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    observed_byte_length bigint NOT NULL
        CONSTRAINT object_verification_byte_length_is_nonnegative
        CHECK (observed_byte_length >= 0),
    verifier_id ergenekon_acquisition.opaque_id NOT NULL,
    verification_evidence_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT object_verification_time_is_bounded CHECK (
        verified_at >= TIMESTAMPTZ '1970-01-01 00:00:00+00'
        AND verified_at <= TIMESTAMPTZ '9999-12-31 23:59:59.999999+00'
    )
);

COMMENT ON TABLE ergenekon_acquisition.object_verification IS
    'Append-only exact digest/length verification result. An acquisition may reference only a successful result that still matches raw_blob. / Append-only tam ozet/boyut dogrulama sonucu. Edinim yalniz raw_blob ile eslesen basarili sonuca baglanabilir.';

-- This is a synchronization projection, not immutable evidence. Direct runtime
-- access is forbidden; append_acquisition_envelope is its only runtime writer.
-- Bu bir senkronizasyon izdusumudur, degismez kanit degildir. Runtime dogrudan
-- erisemez; tek runtime yazari append_acquisition_envelope fonksiyonudur.
CREATE TABLE ergenekon_acquisition.acquisition_stream_checkpoint (
    collector_id ergenekon_acquisition.opaque_id NOT NULL,
    stream_id ergenekon_acquisition.opaque_id NOT NULL,
    last_sequence bigint NOT NULL
        CONSTRAINT checkpoint_sequence_is_nonnegative CHECK (last_sequence >= 0),
    last_envelope_sha256 ergenekon_acquisition.sha256_hex,
    last_entry_hash ergenekon_acquisition.sha256_hex NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (collector_id, stream_id),
    CONSTRAINT checkpoint_genesis_shape_is_valid CHECK (
        (
            last_sequence = 0
            AND last_envelope_sha256 IS NULL
            AND last_entry_hash = repeat('0', 64)
        )
        OR (
            last_sequence > 0
            AND last_envelope_sha256 IS NOT NULL
            AND last_entry_hash <> repeat('0', 64)
        )
    )
);

CREATE TABLE ergenekon_acquisition.acquisition_envelope (
    collector_id ergenekon_acquisition.opaque_id NOT NULL,
    stream_id ergenekon_acquisition.opaque_id NOT NULL,
    stream_sequence bigint NOT NULL
        CONSTRAINT acquisition_sequence_is_positive CHECK (stream_sequence > 0),
    previous_sequence bigint,
    previous_envelope_sha256 ergenekon_acquisition.sha256_hex,
    previous_entry_hash ergenekon_acquisition.sha256_hex NOT NULL,
    entry_hash ergenekon_acquisition.sha256_hex NOT NULL,
    idempotency_key ergenekon_acquisition.opaque_id NOT NULL,
    collector_registry_canonical_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    source_registry_canonical_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    verified_at_unix bigint NOT NULL
        CONSTRAINT acquisition_verified_time_is_positive CHECK (verified_at_unix > 0),
    raw_blob_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.raw_blob (blob_id) ON DELETE RESTRICT,
    raw_object_verification_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.object_verification (verification_id)
        ON DELETE RESTRICT,
    raw_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    raw_byte_length bigint NOT NULL
        CONSTRAINT raw_byte_length_is_positive CHECK (raw_byte_length > 0),
    raw_store_id ergenekon_acquisition.opaque_id NOT NULL,
    raw_object_id ergenekon_acquisition.opaque_id NOT NULL,
    raw_version_id ergenekon_acquisition.opaque_id NOT NULL,
    raw_verifier_id ergenekon_acquisition.opaque_id NOT NULL,
    raw_verified_at_unix_microseconds bigint NOT NULL
        CONSTRAINT raw_verified_time_is_positive
        CHECK (raw_verified_at_unix_microseconds > 0),
    raw_verification_evidence_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    raw_replica_evidence_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    envelope_blob_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.raw_blob (blob_id) ON DELETE RESTRICT,
    envelope_object_verification_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.object_verification (verification_id)
        ON DELETE RESTRICT,
    canonical_envelope_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    canonical_envelope_byte_length bigint NOT NULL
        CONSTRAINT canonical_envelope_byte_length_is_positive
        CHECK (canonical_envelope_byte_length > 0),
    envelope_blob_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    envelope_byte_length bigint NOT NULL
        CONSTRAINT envelope_byte_length_is_positive CHECK (envelope_byte_length > 0),
    envelope_store_id ergenekon_acquisition.opaque_id NOT NULL,
    envelope_object_id ergenekon_acquisition.opaque_id NOT NULL,
    envelope_version_id ergenekon_acquisition.opaque_id NOT NULL,
    envelope_verifier_id ergenekon_acquisition.opaque_id NOT NULL,
    envelope_verified_at_unix_microseconds bigint NOT NULL
        CONSTRAINT envelope_verified_time_is_positive
        CHECK (envelope_verified_at_unix_microseconds > 0),
    envelope_verification_evidence_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    envelope_replica_evidence_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    verification_receipt_blob_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.raw_blob (blob_id) ON DELETE RESTRICT,
    verification_receipt_object_verification_id uuid NOT NULL
        REFERENCES ergenekon_acquisition.object_verification (verification_id)
        ON DELETE RESTRICT,
    verification_receipt_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    verification_receipt_byte_length bigint NOT NULL
        CONSTRAINT verification_receipt_byte_length_is_positive
        CHECK (verification_receipt_byte_length > 0),
    verification_receipt_store_id ergenekon_acquisition.opaque_id NOT NULL,
    verification_receipt_object_id ergenekon_acquisition.opaque_id NOT NULL,
    verification_receipt_version_id ergenekon_acquisition.opaque_id NOT NULL,
    verification_receipt_verifier_id ergenekon_acquisition.opaque_id NOT NULL,
    verification_receipt_verified_at_unix_microseconds bigint NOT NULL
        CONSTRAINT verification_receipt_verified_time_is_positive
        CHECK (verification_receipt_verified_at_unix_microseconds > 0),
    verification_receipt_evidence_sha256 ergenekon_acquisition.sha256_hex NOT NULL,
    verification_receipt_replica_evidence_sha256
        ergenekon_acquisition.sha256_hex NOT NULL,
    collection_completed_at_unix bigint NOT NULL
        CONSTRAINT acquisition_completion_time_is_positive
        CHECK (collection_completed_at_unix > 0),
    CONSTRAINT acquisition_attestation_clock_skew_is_bounded CHECK (
        collection_completed_at_unix <= verified_at_unix
        OR collection_completed_at_unix - verified_at_unix <= 300
    ),
    signature_algorithm text COLLATE "C" NOT NULL
        CONSTRAINT acquisition_signature_algorithm_is_ed25519
        CHECK (signature_algorithm = 'ed25519'),
    collector_signature_schema_version integer NOT NULL
        CONSTRAINT collector_signature_schema_version_is_supported
        CHECK (collector_signature_schema_version = 1),
    collector_key_id ergenekon_acquisition.opaque_id NOT NULL,
    signature_hex ergenekon_acquisition.ed25519_signature_hex NOT NULL,
    signature_verified_by ergenekon_acquisition.opaque_id NOT NULL,
    recorded_at_unix_microseconds bigint NOT NULL
        CONSTRAINT recorded_time_is_positive CHECK (recorded_at_unix_microseconds > 0),
    PRIMARY KEY (collector_id, stream_id, stream_sequence),
    CONSTRAINT acquisition_entry_hash_is_unique
        UNIQUE (collector_id, stream_id, entry_hash),
    CONSTRAINT acquisition_parent_key_is_referenceable
        UNIQUE (collector_id, stream_id, stream_sequence, entry_hash),
    CONSTRAINT acquisition_signed_parent_key_is_referenceable
        UNIQUE (
            collector_id,
            stream_id,
            stream_sequence,
            canonical_envelope_sha256
        ),
    CONSTRAINT acquisition_idempotency_is_unique
        UNIQUE (collector_id, stream_id, idempotency_key),
    CONSTRAINT acquisition_envelope_replay_is_unique
        UNIQUE (collector_id, stream_id, canonical_envelope_sha256),
    CONSTRAINT acquisition_parent_shape_is_valid CHECK (
        (
            stream_sequence = 1
            AND previous_sequence IS NULL
            AND previous_envelope_sha256 IS NULL
            AND previous_entry_hash = repeat('0', 64)
        )
        OR (
            stream_sequence > 1
            AND previous_sequence = stream_sequence - 1
            AND previous_envelope_sha256 IS NOT NULL
            AND previous_entry_hash <> repeat('0', 64)
        )
    ),
    CONSTRAINT acquisition_objects_are_distinct CHECK (
        raw_blob_id <> envelope_blob_id
        AND raw_blob_id <> verification_receipt_blob_id
        AND envelope_blob_id <> verification_receipt_blob_id
        AND raw_object_verification_id <> envelope_object_verification_id
        AND raw_object_verification_id
            <> verification_receipt_object_verification_id
        AND envelope_object_verification_id
            <> verification_receipt_object_verification_id
    ),
    CONSTRAINT acquisition_signed_envelope_parent_exists
        FOREIGN KEY (
            collector_id,
            stream_id,
            previous_sequence,
            previous_envelope_sha256
        )
        REFERENCES ergenekon_acquisition.acquisition_envelope (
            collector_id,
            stream_id,
            stream_sequence,
            canonical_envelope_sha256
        )
        ON DELETE RESTRICT,
    CONSTRAINT acquisition_internal_entry_parent_exists
        FOREIGN KEY (
            collector_id,
            stream_id,
            previous_sequence,
            previous_entry_hash
        )
        REFERENCES ergenekon_acquisition.acquisition_envelope (
            collector_id,
            stream_id,
            stream_sequence,
            entry_hash
        )
        ON DELETE RESTRICT
);

-- A parent can have at most one child. Combined with the parent FK and sequence
-- shape check this rejects forks, gaps, and broken previous hashes even if a
-- privileged migration session attempts a direct insert.
-- Bir ebeveynin en fazla bir cocugu olabilir. Parent FK ve sira kontroluyle birlikte
-- yetkili bir migration oturumunun dogrudan eklemesinde bile fork/gap/bozuk prev reddedilir.
CREATE UNIQUE INDEX acquisition_parent_has_one_child
    ON ergenekon_acquisition.acquisition_envelope (
        collector_id,
        stream_id,
        previous_sequence
    )
    WHERE previous_sequence IS NOT NULL;

COMMENT ON TABLE ergenekon_acquisition.acquisition_envelope IS
    'Append-only digest ledger for externally verified signed collector envelopes. pgcrypto hashes the ledger; it does not verify Ed25519. / Disarida dogrulanmis imzali toplayici zarflari icin append-only ozet defteri. pgcrypto defteri hashler; Ed25519 dogrulamaz.';

CREATE FUNCTION ergenekon_acquisition.reject_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog
AS $function$
BEGIN
    RAISE EXCEPTION USING
        ERRCODE = '55000',
        MESSAGE = format(
            'append-only relation %I.%I rejects %s',
            TG_TABLE_SCHEMA,
            TG_TABLE_NAME,
            TG_OP
        );
END;
$function$;

CREATE TRIGGER raw_blob_reject_update_delete
    BEFORE UPDATE OR DELETE ON ergenekon_acquisition.raw_blob
    FOR EACH ROW EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();
CREATE TRIGGER raw_blob_reject_truncate
    BEFORE TRUNCATE ON ergenekon_acquisition.raw_blob
    FOR EACH STATEMENT EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();

CREATE TRIGGER object_replica_reject_update_delete
    BEFORE UPDATE OR DELETE ON ergenekon_acquisition.object_replica
    FOR EACH ROW EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();
CREATE TRIGGER object_replica_reject_truncate
    BEFORE TRUNCATE ON ergenekon_acquisition.object_replica
    FOR EACH STATEMENT EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();

CREATE TRIGGER object_verification_reject_update_delete
    BEFORE UPDATE OR DELETE ON ergenekon_acquisition.object_verification
    FOR EACH ROW EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();
CREATE TRIGGER object_verification_reject_truncate
    BEFORE TRUNCATE ON ergenekon_acquisition.object_verification
    FOR EACH STATEMENT EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();

CREATE TRIGGER acquisition_envelope_reject_update_delete
    BEFORE UPDATE OR DELETE ON ergenekon_acquisition.acquisition_envelope
    FOR EACH ROW EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();
CREATE TRIGGER acquisition_envelope_reject_truncate
    BEFORE TRUNCATE ON ergenekon_acquisition.acquisition_envelope
    FOR EACH STATEMENT EXECUTE FUNCTION ergenekon_acquisition.reject_append_only_mutation();

CREATE FUNCTION ergenekon_acquisition.enforce_successful_object_verification()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ergenekon_acquisition, pg_temp
AS $function$
DECLARE
    expected_sha256 ergenekon_acquisition.sha256_hex;
    expected_byte_length bigint;
BEGIN
    IF NEW.outcome <> 'verified' THEN
        RETURN NEW;
    END IF;

    SELECT blob.sha256, blob.byte_length
      INTO expected_sha256, expected_byte_length
      FROM ergenekon_acquisition.object_replica AS replica
      JOIN ergenekon_acquisition.raw_blob AS blob
        ON blob.blob_id = replica.blob_id
     WHERE replica.replica_id = NEW.replica_id;

    IF NOT FOUND
       OR NEW.observed_sha256 IS DISTINCT FROM expected_sha256
       OR NEW.observed_byte_length IS DISTINCT FROM expected_byte_length
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'verified object metadata does not match the referenced blob';
    END IF;

    RETURN NEW;
END;
$function$;

CREATE TRIGGER object_verification_must_match_blob
    BEFORE INSERT ON ergenekon_acquisition.object_verification
    FOR EACH ROW EXECUTE FUNCTION ergenekon_acquisition.enforce_successful_object_verification();

CREATE FUNCTION ergenekon_acquisition.frame_text(value text)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog
AS $function$
    SELECT int4send(octet_length(convert_to(value, 'UTF8')))
           || convert_to(value, 'UTF8');
$function$;

CREATE FUNCTION ergenekon_acquisition.compute_object_replica_evidence_hash(
    content_kind ergenekon_acquisition.opaque_id,
    content_sha256 ergenekon_acquisition.sha256_hex,
    content_byte_length bigint,
    store_id ergenekon_acquisition.opaque_id,
    object_id ergenekon_acquisition.opaque_id,
    version_id ergenekon_acquisition.opaque_id,
    verifier_id ergenekon_acquisition.opaque_id,
    verified_at_unix_microseconds bigint,
    verification_evidence_sha256 ergenekon_acquisition.sha256_hex
)
RETURNS ergenekon_acquisition.sha256_hex
LANGUAGE sql
IMMUTABLE
STRICT
PARALLEL SAFE
SET search_path = pg_catalog, ergenekon_acquisition
AS $function$
    SELECT encode(
        public.digest(
            convert_to('ergenekon-object-replica-evidence-v1', 'UTF8')
            || decode('00', 'hex')
            || ergenekon_acquisition.frame_text(content_kind)
            || decode(content_sha256, 'hex')
            || int8send(content_byte_length)
            || ergenekon_acquisition.frame_text(store_id)
            || ergenekon_acquisition.frame_text(object_id)
            || ergenekon_acquisition.frame_text(version_id)
            || ergenekon_acquisition.frame_text('verified')
            || ergenekon_acquisition.frame_text(verifier_id)
            || int8send(verified_at_unix_microseconds)
            || decode(verification_evidence_sha256, 'hex'),
            'sha256'
        ),
        'hex'
    )::ergenekon_acquisition.sha256_hex;
$function$;

CREATE FUNCTION ergenekon_acquisition.compute_acquisition_entry_hash(
    collector_id ergenekon_acquisition.opaque_id,
    stream_id ergenekon_acquisition.opaque_id,
    stream_sequence bigint,
    previous_envelope_sha256 ergenekon_acquisition.sha256_hex,
    previous_entry_hash ergenekon_acquisition.sha256_hex,
    idempotency_key ergenekon_acquisition.opaque_id,
    collector_registry_canonical_sha256 ergenekon_acquisition.sha256_hex,
    source_registry_canonical_sha256 ergenekon_acquisition.sha256_hex,
    verified_at_unix bigint,
    raw_blob_id uuid,
    raw_object_verification_id uuid,
    raw_sha256 ergenekon_acquisition.sha256_hex,
    raw_byte_length bigint,
    raw_verifier_id ergenekon_acquisition.opaque_id,
    raw_verified_at_unix_microseconds bigint,
    raw_verification_evidence_sha256 ergenekon_acquisition.sha256_hex,
    raw_replica_evidence_sha256 ergenekon_acquisition.sha256_hex,
    envelope_blob_id uuid,
    envelope_object_verification_id uuid,
    canonical_envelope_sha256 ergenekon_acquisition.sha256_hex,
    canonical_envelope_byte_length bigint,
    envelope_blob_sha256 ergenekon_acquisition.sha256_hex,
    envelope_byte_length bigint,
    envelope_verifier_id ergenekon_acquisition.opaque_id,
    envelope_verified_at_unix_microseconds bigint,
    envelope_verification_evidence_sha256 ergenekon_acquisition.sha256_hex,
    envelope_replica_evidence_sha256 ergenekon_acquisition.sha256_hex,
    verification_receipt_blob_id uuid,
    verification_receipt_object_verification_id uuid,
    verification_receipt_sha256 ergenekon_acquisition.sha256_hex,
    verification_receipt_byte_length bigint,
    verification_receipt_verifier_id ergenekon_acquisition.opaque_id,
    verification_receipt_verified_at_unix_microseconds bigint,
    verification_receipt_evidence_sha256 ergenekon_acquisition.sha256_hex,
    verification_receipt_replica_evidence_sha256 ergenekon_acquisition.sha256_hex,
    collection_completed_at_unix bigint,
    signature_algorithm text,
    collector_signature_schema_version integer,
    collector_key_id ergenekon_acquisition.opaque_id,
    signature_hex ergenekon_acquisition.ed25519_signature_hex,
    signature_verified_by ergenekon_acquisition.opaque_id,
    recorded_at_unix_microseconds bigint
)
RETURNS ergenekon_acquisition.sha256_hex
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
SET search_path = pg_catalog, ergenekon_acquisition
AS $function$
    SELECT encode(
        public.digest(
            convert_to('ergenekon-acquisition-ledger-v1', 'UTF8')
            || decode('00', 'hex')
            || ergenekon_acquisition.frame_text(collector_id)
            || ergenekon_acquisition.frame_text(stream_id)
            || int8send(stream_sequence)
            || CASE
                WHEN previous_envelope_sha256 IS NULL THEN decode('00', 'hex')
                ELSE decode('01', 'hex') || decode(previous_envelope_sha256, 'hex')
               END
            || decode(previous_entry_hash, 'hex')
            || ergenekon_acquisition.frame_text(idempotency_key)
            || decode(collector_registry_canonical_sha256, 'hex')
            || decode(source_registry_canonical_sha256, 'hex')
            || int8send(verified_at_unix)
            || uuid_send(raw_blob_id)
            || uuid_send(raw_object_verification_id)
            || decode(raw_sha256, 'hex')
            || int8send(raw_byte_length)
            || ergenekon_acquisition.frame_text(raw_verifier_id)
            || int8send(raw_verified_at_unix_microseconds)
            || decode(raw_verification_evidence_sha256, 'hex')
            || decode(raw_replica_evidence_sha256, 'hex')
            || uuid_send(envelope_blob_id)
            || uuid_send(envelope_object_verification_id)
            || decode(canonical_envelope_sha256, 'hex')
            || int8send(canonical_envelope_byte_length)
            || decode(envelope_blob_sha256, 'hex')
            || int8send(envelope_byte_length)
            || ergenekon_acquisition.frame_text(envelope_verifier_id)
            || int8send(envelope_verified_at_unix_microseconds)
            || decode(envelope_verification_evidence_sha256, 'hex')
            || decode(envelope_replica_evidence_sha256, 'hex')
            || uuid_send(verification_receipt_blob_id)
            || uuid_send(verification_receipt_object_verification_id)
            || decode(verification_receipt_sha256, 'hex')
            || int8send(verification_receipt_byte_length)
            || ergenekon_acquisition.frame_text(verification_receipt_verifier_id)
            || int8send(verification_receipt_verified_at_unix_microseconds)
            || decode(verification_receipt_evidence_sha256, 'hex')
            || decode(verification_receipt_replica_evidence_sha256, 'hex')
            || int8send(collection_completed_at_unix)
            || ergenekon_acquisition.frame_text(signature_algorithm)
            || int4send(collector_signature_schema_version)
            || ergenekon_acquisition.frame_text(collector_key_id)
            || decode(signature_hex, 'hex')
            || ergenekon_acquisition.frame_text(signature_verified_by)
            || int8send(recorded_at_unix_microseconds),
            'sha256'
        ),
        'hex'
    )::ergenekon_acquisition.sha256_hex;
$function$;

CREATE FUNCTION ergenekon_acquisition.append_acquisition_envelope(
    p_collector_id ergenekon_acquisition.opaque_id,
    p_stream_id ergenekon_acquisition.opaque_id,
    p_stream_sequence bigint,
    p_idempotency_key ergenekon_acquisition.opaque_id,
    p_previous_envelope_sha256 ergenekon_acquisition.sha256_hex,
    p_canonical_envelope_sha256 ergenekon_acquisition.sha256_hex,
    p_canonical_envelope_byte_length bigint,
    p_collector_registry_canonical_sha256 ergenekon_acquisition.sha256_hex,
    p_source_registry_canonical_sha256 ergenekon_acquisition.sha256_hex,
    p_verified_at_unix bigint,
    p_artifact_sha256 ergenekon_acquisition.sha256_hex,
    p_artifact_byte_length bigint,
    p_artifact_store_id ergenekon_acquisition.opaque_id,
    p_artifact_object_id ergenekon_acquisition.opaque_id,
    p_artifact_version_id ergenekon_acquisition.opaque_id,
    p_raw_object_verification_id uuid,
    p_envelope_object_verification_id uuid,
    p_verification_receipt_object_verification_id uuid,
    p_collection_completed_at_unix bigint,
    p_signature_algorithm text,
    p_collector_signature_schema_version integer,
    p_collector_key_id ergenekon_acquisition.opaque_id,
    p_signature_hex ergenekon_acquisition.ed25519_signature_hex
)
RETURNS TABLE (
    appended_sequence bigint,
    appended_entry_hash text,
    was_replay boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, ergenekon_acquisition, pg_temp
AS $function$
DECLARE
    zero_hash constant ergenekon_acquisition.sha256_hex := repeat('0', 64);
    checkpoint ergenekon_acquisition.acquisition_stream_checkpoint%ROWTYPE;
    head_entry ergenekon_acquisition.acquisition_envelope%ROWTYPE;
    existing_entry ergenekon_acquisition.acquisition_envelope%ROWTYPE;
    raw_object record;
    envelope_object record;
    receipt_object record;
    raw_replica_evidence ergenekon_acquisition.sha256_hex;
    envelope_replica_evidence ergenekon_acquisition.sha256_hex;
    receipt_replica_evidence ergenekon_acquisition.sha256_hex;
    new_entry_hash ergenekon_acquisition.sha256_hex;
    recomputed_head_hash ergenekon_acquisition.sha256_hex;
    verifier_principal ergenekon_acquisition.opaque_id;
    recorded_at_micros bigint;
    updated_rows integer;
BEGIN
    verifier_principal := session_user::ergenekon_acquisition.opaque_id;

    IF p_stream_sequence <= 0
       OR p_verified_at_unix <= 0
       OR p_collection_completed_at_unix <= 0
       OR (
            p_collection_completed_at_unix > p_verified_at_unix
            AND p_collection_completed_at_unix - p_verified_at_unix > 300
       )
       OR p_artifact_byte_length <= 0
       OR p_canonical_envelope_byte_length <= 0
       OR p_collector_signature_schema_version <> 1
       OR p_artifact_object_id <> ('sha256.' || p_artifact_sha256)
       OR (p_stream_sequence = 1) <> (p_previous_envelope_sha256 IS NULL)
       OR p_signature_algorithm IS DISTINCT FROM 'ed25519'
       OR p_raw_object_verification_id = p_envelope_object_verification_id
       OR p_raw_object_verification_id
            = p_verification_receipt_object_verification_id
       OR p_envelope_object_verification_id
            = p_verification_receipt_object_verification_id
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'invalid acquisition append arguments';
    END IF;

    INSERT INTO ergenekon_acquisition.acquisition_stream_checkpoint (
        collector_id,
        stream_id,
        last_sequence,
        last_envelope_sha256,
        last_entry_hash
    ) VALUES (
        p_collector_id,
        p_stream_id,
        0,
        NULL,
        zero_hash
    )
    ON CONFLICT (collector_id, stream_id) DO NOTHING;

    SELECT stream_checkpoint.*
      INTO STRICT checkpoint
      FROM ergenekon_acquisition.acquisition_stream_checkpoint AS stream_checkpoint
     WHERE stream_checkpoint.collector_id = p_collector_id
       AND stream_checkpoint.stream_id = p_stream_id
     FOR UPDATE;

    -- The mutable checkpoint is never accepted without reconciling it to the
    -- immutable ledger. This makes direct projection damage fail closed.
    -- Mutable checkpoint, degismez defterle eslesmeden kabul edilmez.
    IF checkpoint.last_sequence = 0 THEN
        IF checkpoint.last_envelope_sha256 IS NOT NULL
           OR checkpoint.last_entry_hash <> zero_hash
           OR EXISTS (
                SELECT 1
                  FROM ergenekon_acquisition.acquisition_envelope AS ledger
                 WHERE ledger.collector_id = p_collector_id
                   AND ledger.stream_id = p_stream_id
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'acquisition checkpoint does not match its ledger';
        END IF;
    ELSE
        SELECT ledger.*
          INTO head_entry
          FROM ergenekon_acquisition.acquisition_envelope AS ledger
         WHERE ledger.collector_id = p_collector_id
           AND ledger.stream_id = p_stream_id
           AND ledger.stream_sequence = checkpoint.last_sequence;

        IF NOT FOUND
           OR head_entry.canonical_envelope_sha256
                IS DISTINCT FROM checkpoint.last_envelope_sha256
           OR head_entry.entry_hash IS DISTINCT FROM checkpoint.last_entry_hash
           OR EXISTS (
                SELECT 1
                  FROM ergenekon_acquisition.acquisition_envelope AS ledger
                 WHERE ledger.collector_id = p_collector_id
                   AND ledger.stream_id = p_stream_id
                   AND ledger.stream_sequence > checkpoint.last_sequence
           )
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'acquisition checkpoint does not match its ledger';
        END IF;

        -- Recompute all three domain-separated replica commitments from the
        -- immutable head snapshots. Rehashing entry_hash alone is insufficient:
        -- store/object/version fields are bound through these commitments.
        -- Uc replica taahhudunu immutable head snapshot'larindan yeniden hesapla.
        raw_replica_evidence :=
            ergenekon_acquisition.compute_object_replica_evidence_hash(
                'provider_payload',
                head_entry.raw_sha256,
                head_entry.raw_byte_length,
                head_entry.raw_store_id,
                head_entry.raw_object_id,
                head_entry.raw_version_id,
                head_entry.raw_verifier_id,
                head_entry.raw_verified_at_unix_microseconds,
                head_entry.raw_verification_evidence_sha256
            );

        envelope_replica_evidence :=
            ergenekon_acquisition.compute_object_replica_evidence_hash(
                'collector_envelope',
                head_entry.envelope_blob_sha256,
                head_entry.envelope_byte_length,
                head_entry.envelope_store_id,
                head_entry.envelope_object_id,
                head_entry.envelope_version_id,
                head_entry.envelope_verifier_id,
                head_entry.envelope_verified_at_unix_microseconds,
                head_entry.envelope_verification_evidence_sha256
            );

        receipt_replica_evidence :=
            ergenekon_acquisition.compute_object_replica_evidence_hash(
                'verified_acquisition_receipt',
                head_entry.verification_receipt_sha256,
                head_entry.verification_receipt_byte_length,
                head_entry.verification_receipt_store_id,
                head_entry.verification_receipt_object_id,
                head_entry.verification_receipt_version_id,
                head_entry.verification_receipt_verifier_id,
                head_entry.verification_receipt_verified_at_unix_microseconds,
                head_entry.verification_receipt_evidence_sha256
            );

        IF raw_replica_evidence
                IS DISTINCT FROM head_entry.raw_replica_evidence_sha256
           OR envelope_replica_evidence
                IS DISTINCT FROM head_entry.envelope_replica_evidence_sha256
           OR receipt_replica_evidence IS DISTINCT FROM
                head_entry.verification_receipt_replica_evidence_sha256
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'checkpoint head replica evidence does not match its immutable snapshots';
        END IF;

        recomputed_head_hash := ergenekon_acquisition.compute_acquisition_entry_hash(
            head_entry.collector_id,
            head_entry.stream_id,
            head_entry.stream_sequence,
            head_entry.previous_envelope_sha256,
            head_entry.previous_entry_hash,
            head_entry.idempotency_key,
            head_entry.collector_registry_canonical_sha256,
            head_entry.source_registry_canonical_sha256,
            head_entry.verified_at_unix,
            head_entry.raw_blob_id,
            head_entry.raw_object_verification_id,
            head_entry.raw_sha256,
            head_entry.raw_byte_length,
            head_entry.raw_verifier_id,
            head_entry.raw_verified_at_unix_microseconds,
            head_entry.raw_verification_evidence_sha256,
            head_entry.raw_replica_evidence_sha256,
            head_entry.envelope_blob_id,
            head_entry.envelope_object_verification_id,
            head_entry.canonical_envelope_sha256,
            head_entry.canonical_envelope_byte_length,
            head_entry.envelope_blob_sha256,
            head_entry.envelope_byte_length,
            head_entry.envelope_verifier_id,
            head_entry.envelope_verified_at_unix_microseconds,
            head_entry.envelope_verification_evidence_sha256,
            head_entry.envelope_replica_evidence_sha256,
            head_entry.verification_receipt_blob_id,
            head_entry.verification_receipt_object_verification_id,
            head_entry.verification_receipt_sha256,
            head_entry.verification_receipt_byte_length,
            head_entry.verification_receipt_verifier_id,
            head_entry.verification_receipt_verified_at_unix_microseconds,
            head_entry.verification_receipt_evidence_sha256,
            head_entry.verification_receipt_replica_evidence_sha256,
            head_entry.collection_completed_at_unix,
            head_entry.signature_algorithm,
            head_entry.collector_signature_schema_version,
            head_entry.collector_key_id,
            head_entry.signature_hex,
            head_entry.signature_verified_by,
            head_entry.recorded_at_unix_microseconds
        );

        IF recomputed_head_hash IS DISTINCT FROM checkpoint.last_entry_hash THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'checkpoint head hash does not match its immutable fields';
        END IF;
    END IF;

    SELECT ledger.*
      INTO existing_entry
      FROM ergenekon_acquisition.acquisition_envelope AS ledger
     WHERE ledger.collector_id = p_collector_id
       AND ledger.stream_id = p_stream_id
       AND ledger.idempotency_key = p_idempotency_key;

    IF FOUND THEN
        IF existing_entry.stream_sequence IS DISTINCT FROM p_stream_sequence
           OR existing_entry.previous_envelope_sha256
                IS DISTINCT FROM p_previous_envelope_sha256
           OR existing_entry.canonical_envelope_sha256
                IS DISTINCT FROM p_canonical_envelope_sha256
           OR existing_entry.canonical_envelope_byte_length
                IS DISTINCT FROM p_canonical_envelope_byte_length
           OR existing_entry.collector_registry_canonical_sha256
                IS DISTINCT FROM p_collector_registry_canonical_sha256
           OR existing_entry.source_registry_canonical_sha256
                IS DISTINCT FROM p_source_registry_canonical_sha256
           OR existing_entry.verified_at_unix IS DISTINCT FROM p_verified_at_unix
           OR existing_entry.raw_sha256 IS DISTINCT FROM p_artifact_sha256
           OR existing_entry.raw_byte_length IS DISTINCT FROM p_artifact_byte_length
           OR existing_entry.raw_store_id IS DISTINCT FROM p_artifact_store_id
           OR existing_entry.raw_object_id IS DISTINCT FROM p_artifact_object_id
           OR existing_entry.raw_version_id IS DISTINCT FROM p_artifact_version_id
           OR existing_entry.raw_object_verification_id
                IS DISTINCT FROM p_raw_object_verification_id
           OR existing_entry.envelope_object_verification_id
                IS DISTINCT FROM p_envelope_object_verification_id
           OR existing_entry.verification_receipt_object_verification_id
                IS DISTINCT FROM p_verification_receipt_object_verification_id
           OR existing_entry.collection_completed_at_unix
                IS DISTINCT FROM p_collection_completed_at_unix
           OR existing_entry.signature_algorithm IS DISTINCT FROM p_signature_algorithm
           OR existing_entry.collector_signature_schema_version
                IS DISTINCT FROM p_collector_signature_schema_version
           OR existing_entry.collector_key_id IS DISTINCT FROM p_collector_key_id
           OR existing_entry.signature_hex IS DISTINCT FROM p_signature_hex
           OR existing_entry.signature_verified_by
                IS DISTINCT FROM verifier_principal
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '22023',
                MESSAGE = 'idempotency key was already used for different acquisition bytes or metadata';
        END IF;

        -- Re-resolve immutable verification metadata before returning a replay.
        -- Verification kimligini replay yanitindan once tekrar immutable kayittan coz.
        SELECT
            blob.blob_id,
            blob.sha256,
            blob.byte_length,
            blob.content_kind,
            replica.store_id,
            replica.object_id,
            replica.version_id,
            verification.outcome,
            verification.observed_sha256,
            verification.observed_byte_length,
            verification.verifier_id,
            floor(extract(epoch FROM verification.verified_at) * 1000000)::bigint
                AS verified_at_unix_microseconds,
            verification.verification_evidence_sha256
          INTO raw_object
          FROM ergenekon_acquisition.object_verification AS verification
          JOIN ergenekon_acquisition.object_replica AS replica
            ON replica.replica_id = verification.replica_id
          JOIN ergenekon_acquisition.raw_blob AS blob
            ON blob.blob_id = replica.blob_id
         WHERE verification.verification_id = existing_entry.raw_object_verification_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed raw-object verification metadata is missing';
        END IF;

        raw_replica_evidence :=
            ergenekon_acquisition.compute_object_replica_evidence_hash(
                raw_object.content_kind,
                raw_object.sha256,
                raw_object.byte_length,
                raw_object.store_id,
                raw_object.object_id,
                raw_object.version_id,
                raw_object.verifier_id,
                raw_object.verified_at_unix_microseconds,
                raw_object.verification_evidence_sha256
            );

        IF raw_object.outcome IS DISTINCT FROM 'verified'
           OR raw_object.content_kind IS DISTINCT FROM 'provider_payload'
           OR raw_object.blob_id IS DISTINCT FROM existing_entry.raw_blob_id
           OR raw_object.sha256 IS DISTINCT FROM existing_entry.raw_sha256
           OR raw_object.byte_length IS DISTINCT FROM existing_entry.raw_byte_length
           OR raw_object.observed_sha256 IS DISTINCT FROM existing_entry.raw_sha256
           OR raw_object.observed_byte_length IS DISTINCT FROM existing_entry.raw_byte_length
           OR raw_object.store_id IS DISTINCT FROM existing_entry.raw_store_id
           OR raw_object.object_id IS DISTINCT FROM existing_entry.raw_object_id
           OR raw_object.version_id IS DISTINCT FROM existing_entry.raw_version_id
           OR raw_object.verifier_id IS DISTINCT FROM existing_entry.raw_verifier_id
           OR raw_object.verified_at_unix_microseconds
                IS DISTINCT FROM existing_entry.raw_verified_at_unix_microseconds
           OR raw_object.verification_evidence_sha256
                IS DISTINCT FROM existing_entry.raw_verification_evidence_sha256
           OR raw_replica_evidence
                IS DISTINCT FROM existing_entry.raw_replica_evidence_sha256
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed raw-object verification metadata does not match the ledger';
        END IF;

        SELECT
            blob.blob_id,
            blob.sha256,
            blob.byte_length,
            blob.content_kind,
            replica.store_id,
            replica.object_id,
            replica.version_id,
            verification.outcome,
            verification.observed_sha256,
            verification.observed_byte_length,
            verification.verifier_id,
            floor(extract(epoch FROM verification.verified_at) * 1000000)::bigint
                AS verified_at_unix_microseconds,
            verification.verification_evidence_sha256
          INTO envelope_object
          FROM ergenekon_acquisition.object_verification AS verification
          JOIN ergenekon_acquisition.object_replica AS replica
            ON replica.replica_id = verification.replica_id
          JOIN ergenekon_acquisition.raw_blob AS blob
            ON blob.blob_id = replica.blob_id
         WHERE verification.verification_id = existing_entry.envelope_object_verification_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed envelope verification metadata is missing';
        END IF;

        envelope_replica_evidence :=
            ergenekon_acquisition.compute_object_replica_evidence_hash(
                envelope_object.content_kind,
                envelope_object.sha256,
                envelope_object.byte_length,
                envelope_object.store_id,
                envelope_object.object_id,
                envelope_object.version_id,
                envelope_object.verifier_id,
                envelope_object.verified_at_unix_microseconds,
                envelope_object.verification_evidence_sha256
            );

        IF envelope_object.outcome IS DISTINCT FROM 'verified'
           OR envelope_object.content_kind IS DISTINCT FROM 'collector_envelope'
           OR envelope_object.blob_id IS DISTINCT FROM existing_entry.envelope_blob_id
           OR envelope_object.sha256 IS DISTINCT FROM existing_entry.envelope_blob_sha256
           OR envelope_object.byte_length IS DISTINCT FROM existing_entry.envelope_byte_length
           OR envelope_object.observed_sha256
                IS DISTINCT FROM existing_entry.envelope_blob_sha256
           OR envelope_object.observed_byte_length
                IS DISTINCT FROM existing_entry.envelope_byte_length
           OR envelope_object.store_id IS DISTINCT FROM existing_entry.envelope_store_id
           OR envelope_object.object_id IS DISTINCT FROM existing_entry.envelope_object_id
           OR envelope_object.version_id IS DISTINCT FROM existing_entry.envelope_version_id
           OR envelope_object.verifier_id
                IS DISTINCT FROM existing_entry.envelope_verifier_id
           OR envelope_object.verified_at_unix_microseconds
                IS DISTINCT FROM existing_entry.envelope_verified_at_unix_microseconds
           OR envelope_object.verification_evidence_sha256
                IS DISTINCT FROM existing_entry.envelope_verification_evidence_sha256
           OR envelope_replica_evidence
                IS DISTINCT FROM existing_entry.envelope_replica_evidence_sha256
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed envelope verification metadata does not match the ledger';
        END IF;

        SELECT
            blob.blob_id,
            blob.sha256,
            blob.byte_length,
            blob.content_kind,
            replica.store_id,
            replica.object_id,
            replica.version_id,
            verification.outcome,
            verification.observed_sha256,
            verification.observed_byte_length,
            verification.verifier_id,
            floor(extract(epoch FROM verification.verified_at) * 1000000)::bigint
                AS verified_at_unix_microseconds,
            verification.verification_evidence_sha256
          INTO receipt_object
          FROM ergenekon_acquisition.object_verification AS verification
          JOIN ergenekon_acquisition.object_replica AS replica
            ON replica.replica_id = verification.replica_id
          JOIN ergenekon_acquisition.raw_blob AS blob
            ON blob.blob_id = replica.blob_id
         WHERE verification.verification_id =
               existing_entry.verification_receipt_object_verification_id;

        IF NOT FOUND THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed verification-receipt metadata is missing';
        END IF;

        receipt_replica_evidence :=
            ergenekon_acquisition.compute_object_replica_evidence_hash(
                receipt_object.content_kind,
                receipt_object.sha256,
                receipt_object.byte_length,
                receipt_object.store_id,
                receipt_object.object_id,
                receipt_object.version_id,
                receipt_object.verifier_id,
                receipt_object.verified_at_unix_microseconds,
                receipt_object.verification_evidence_sha256
            );

        IF receipt_object.outcome IS DISTINCT FROM 'verified'
           OR receipt_object.content_kind
                IS DISTINCT FROM 'verified_acquisition_receipt'
           OR receipt_object.blob_id
                IS DISTINCT FROM existing_entry.verification_receipt_blob_id
           OR receipt_object.sha256
                IS DISTINCT FROM existing_entry.verification_receipt_sha256
           OR receipt_object.byte_length
                IS DISTINCT FROM existing_entry.verification_receipt_byte_length
           OR receipt_object.observed_sha256
                IS DISTINCT FROM existing_entry.verification_receipt_sha256
           OR receipt_object.observed_byte_length
                IS DISTINCT FROM existing_entry.verification_receipt_byte_length
           OR receipt_object.store_id
                IS DISTINCT FROM existing_entry.verification_receipt_store_id
           OR receipt_object.object_id
                IS DISTINCT FROM existing_entry.verification_receipt_object_id
           OR receipt_object.version_id
                IS DISTINCT FROM existing_entry.verification_receipt_version_id
           OR receipt_object.verifier_id
                IS DISTINCT FROM existing_entry.verification_receipt_verifier_id
           OR receipt_object.verified_at_unix_microseconds
                IS DISTINCT FROM
                    existing_entry.verification_receipt_verified_at_unix_microseconds
           OR receipt_object.verification_evidence_sha256
                IS DISTINCT FROM existing_entry.verification_receipt_evidence_sha256
           OR receipt_replica_evidence
                IS DISTINCT FROM existing_entry.verification_receipt_replica_evidence_sha256
        THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed verification-receipt metadata does not match the ledger';
        END IF;

        new_entry_hash := ergenekon_acquisition.compute_acquisition_entry_hash(
            existing_entry.collector_id,
            existing_entry.stream_id,
            existing_entry.stream_sequence,
            existing_entry.previous_envelope_sha256,
            existing_entry.previous_entry_hash,
            existing_entry.idempotency_key,
            existing_entry.collector_registry_canonical_sha256,
            existing_entry.source_registry_canonical_sha256,
            existing_entry.verified_at_unix,
            existing_entry.raw_blob_id,
            existing_entry.raw_object_verification_id,
            existing_entry.raw_sha256,
            existing_entry.raw_byte_length,
            existing_entry.raw_verifier_id,
            existing_entry.raw_verified_at_unix_microseconds,
            existing_entry.raw_verification_evidence_sha256,
            existing_entry.raw_replica_evidence_sha256,
            existing_entry.envelope_blob_id,
            existing_entry.envelope_object_verification_id,
            existing_entry.canonical_envelope_sha256,
            existing_entry.canonical_envelope_byte_length,
            existing_entry.envelope_blob_sha256,
            existing_entry.envelope_byte_length,
            existing_entry.envelope_verifier_id,
            existing_entry.envelope_verified_at_unix_microseconds,
            existing_entry.envelope_verification_evidence_sha256,
            existing_entry.envelope_replica_evidence_sha256,
            existing_entry.verification_receipt_blob_id,
            existing_entry.verification_receipt_object_verification_id,
            existing_entry.verification_receipt_sha256,
            existing_entry.verification_receipt_byte_length,
            existing_entry.verification_receipt_verifier_id,
            existing_entry.verification_receipt_verified_at_unix_microseconds,
            existing_entry.verification_receipt_evidence_sha256,
            existing_entry.verification_receipt_replica_evidence_sha256,
            existing_entry.collection_completed_at_unix,
            existing_entry.signature_algorithm,
            existing_entry.collector_signature_schema_version,
            existing_entry.collector_key_id,
            existing_entry.signature_hex,
            existing_entry.signature_verified_by,
            existing_entry.recorded_at_unix_microseconds
        );

        IF new_entry_hash IS DISTINCT FROM existing_entry.entry_hash THEN
            RAISE EXCEPTION USING
                ERRCODE = '55000',
                MESSAGE = 'replayed acquisition entry hash does not match its immutable fields';
        END IF;

        appended_sequence := existing_entry.stream_sequence;
        appended_entry_hash := existing_entry.entry_hash;
        was_replay := true;
        RETURN NEXT;
        RETURN;
    END IF;

    IF checkpoint.last_sequence = 9223372036854775807
       OR p_stream_sequence <> checkpoint.last_sequence + 1
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'acquisition sequence is not the next checkpoint sequence';
    END IF;

    IF p_previous_envelope_sha256
        IS DISTINCT FROM checkpoint.last_envelope_sha256
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'signed previous-envelope digest does not match the checkpoint';
    END IF;

    SELECT
        blob.blob_id,
        blob.sha256,
        blob.byte_length,
        blob.content_kind,
        replica.store_id,
        replica.object_id,
        replica.version_id,
        verification.outcome,
        verification.observed_sha256,
        verification.observed_byte_length,
        verification.verifier_id,
        floor(extract(epoch FROM verification.verified_at) * 1000000)::bigint
            AS verified_at_unix_microseconds,
        verification.verification_evidence_sha256
      INTO raw_object
      FROM ergenekon_acquisition.object_verification AS verification
      JOIN ergenekon_acquisition.object_replica AS replica
        ON replica.replica_id = verification.replica_id
      JOIN ergenekon_acquisition.raw_blob AS blob
        ON blob.blob_id = replica.blob_id
     WHERE verification.verification_id = p_raw_object_verification_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'raw provider object verification is absent';
    END IF;

    raw_replica_evidence :=
        ergenekon_acquisition.compute_object_replica_evidence_hash(
            raw_object.content_kind,
            raw_object.sha256,
            raw_object.byte_length,
            raw_object.store_id,
            raw_object.object_id,
            raw_object.version_id,
            raw_object.verifier_id,
            raw_object.verified_at_unix_microseconds,
            raw_object.verification_evidence_sha256
        );

    IF raw_object.outcome IS DISTINCT FROM 'verified'
       OR raw_object.content_kind IS DISTINCT FROM 'provider_payload'
       OR raw_object.byte_length <= 0
       OR raw_object.observed_sha256 IS DISTINCT FROM raw_object.sha256
       OR raw_object.observed_byte_length IS DISTINCT FROM raw_object.byte_length
       OR raw_object.sha256 IS DISTINCT FROM p_artifact_sha256
       OR raw_object.byte_length IS DISTINCT FROM p_artifact_byte_length
       OR raw_object.store_id IS DISTINCT FROM p_artifact_store_id
       OR raw_object.object_id IS DISTINCT FROM p_artifact_object_id
       OR raw_object.version_id IS DISTINCT FROM p_artifact_version_id
       OR raw_object.object_id <> ('sha256.' || raw_object.sha256)
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'raw provider object is absent, unverified, empty, or inconsistent';
    END IF;

    SELECT
        blob.blob_id,
        blob.sha256,
        blob.byte_length,
        blob.content_kind,
        replica.store_id,
        replica.object_id,
        replica.version_id,
        verification.outcome,
        verification.observed_sha256,
        verification.observed_byte_length,
        verification.verifier_id,
        floor(extract(epoch FROM verification.verified_at) * 1000000)::bigint
            AS verified_at_unix_microseconds,
        verification.verification_evidence_sha256
      INTO envelope_object
      FROM ergenekon_acquisition.object_verification AS verification
      JOIN ergenekon_acquisition.object_replica AS replica
        ON replica.replica_id = verification.replica_id
      JOIN ergenekon_acquisition.raw_blob AS blob
        ON blob.blob_id = replica.blob_id
     WHERE verification.verification_id = p_envelope_object_verification_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'collector envelope object verification is absent';
    END IF;

    envelope_replica_evidence :=
        ergenekon_acquisition.compute_object_replica_evidence_hash(
            envelope_object.content_kind,
            envelope_object.sha256,
            envelope_object.byte_length,
            envelope_object.store_id,
            envelope_object.object_id,
            envelope_object.version_id,
            envelope_object.verifier_id,
            envelope_object.verified_at_unix_microseconds,
            envelope_object.verification_evidence_sha256
        );

    IF envelope_object.outcome IS DISTINCT FROM 'verified'
       OR envelope_object.content_kind IS DISTINCT FROM 'collector_envelope'
       OR envelope_object.byte_length <= 0
       OR envelope_object.observed_sha256 IS DISTINCT FROM envelope_object.sha256
       OR envelope_object.observed_byte_length IS DISTINCT FROM envelope_object.byte_length
       OR envelope_object.object_id <> ('sha256.' || envelope_object.sha256)
       OR envelope_object.blob_id = raw_object.blob_id
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'collector envelope object is absent, unverified, empty, or inconsistent';
    END IF;

    SELECT
        blob.blob_id,
        blob.sha256,
        blob.byte_length,
        blob.content_kind,
        replica.store_id,
        replica.object_id,
        replica.version_id,
        verification.outcome,
        verification.observed_sha256,
        verification.observed_byte_length,
        verification.verifier_id,
        floor(extract(epoch FROM verification.verified_at) * 1000000)::bigint
            AS verified_at_unix_microseconds,
        verification.verification_evidence_sha256
      INTO receipt_object
      FROM ergenekon_acquisition.object_verification AS verification
      JOIN ergenekon_acquisition.object_replica AS replica
        ON replica.replica_id = verification.replica_id
      JOIN ergenekon_acquisition.raw_blob AS blob
        ON blob.blob_id = replica.blob_id
     WHERE verification.verification_id =
           p_verification_receipt_object_verification_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'verification receipt object verification is absent';
    END IF;

    receipt_replica_evidence :=
        ergenekon_acquisition.compute_object_replica_evidence_hash(
            receipt_object.content_kind,
            receipt_object.sha256,
            receipt_object.byte_length,
            receipt_object.store_id,
            receipt_object.object_id,
            receipt_object.version_id,
            receipt_object.verifier_id,
            receipt_object.verified_at_unix_microseconds,
            receipt_object.verification_evidence_sha256
        );

    IF receipt_object.outcome IS DISTINCT FROM 'verified'
       OR receipt_object.content_kind
            IS DISTINCT FROM 'verified_acquisition_receipt'
       OR receipt_object.byte_length <= 0
       OR receipt_object.observed_sha256 IS DISTINCT FROM receipt_object.sha256
       OR receipt_object.observed_byte_length IS DISTINCT FROM receipt_object.byte_length
       OR receipt_object.object_id <> ('sha256.' || receipt_object.sha256)
       OR receipt_object.blob_id = raw_object.blob_id
       OR receipt_object.blob_id = envelope_object.blob_id
    THEN
        RAISE EXCEPTION USING
            ERRCODE = '22023',
            MESSAGE = 'verification receipt object is unverified, empty, or inconsistent';
    END IF;

    recorded_at_micros := floor(
        extract(epoch FROM clock_timestamp()) * 1000000
    )::bigint;

    new_entry_hash := ergenekon_acquisition.compute_acquisition_entry_hash(
        p_collector_id,
        p_stream_id,
        p_stream_sequence,
        p_previous_envelope_sha256,
        checkpoint.last_entry_hash,
        p_idempotency_key,
        p_collector_registry_canonical_sha256,
        p_source_registry_canonical_sha256,
        p_verified_at_unix,
        raw_object.blob_id,
        p_raw_object_verification_id,
        raw_object.sha256,
        raw_object.byte_length,
        raw_object.verifier_id,
        raw_object.verified_at_unix_microseconds,
        raw_object.verification_evidence_sha256,
        raw_replica_evidence,
        envelope_object.blob_id,
        p_envelope_object_verification_id,
        p_canonical_envelope_sha256,
        p_canonical_envelope_byte_length,
        envelope_object.sha256,
        envelope_object.byte_length,
        envelope_object.verifier_id,
        envelope_object.verified_at_unix_microseconds,
        envelope_object.verification_evidence_sha256,
        envelope_replica_evidence,
        receipt_object.blob_id,
        p_verification_receipt_object_verification_id,
        receipt_object.sha256,
        receipt_object.byte_length,
        receipt_object.verifier_id,
        receipt_object.verified_at_unix_microseconds,
        receipt_object.verification_evidence_sha256,
        receipt_replica_evidence,
        p_collection_completed_at_unix,
        p_signature_algorithm,
        p_collector_signature_schema_version,
        p_collector_key_id,
        p_signature_hex,
        verifier_principal,
        recorded_at_micros
    );

    INSERT INTO ergenekon_acquisition.acquisition_envelope (
        collector_id,
        stream_id,
        stream_sequence,
        previous_sequence,
        previous_envelope_sha256,
        previous_entry_hash,
        entry_hash,
        idempotency_key,
        collector_registry_canonical_sha256,
        source_registry_canonical_sha256,
        verified_at_unix,
        raw_blob_id,
        raw_object_verification_id,
        raw_sha256,
        raw_byte_length,
        raw_store_id,
        raw_object_id,
        raw_version_id,
        raw_verifier_id,
        raw_verified_at_unix_microseconds,
        raw_verification_evidence_sha256,
        raw_replica_evidence_sha256,
        envelope_blob_id,
        envelope_object_verification_id,
        canonical_envelope_sha256,
        canonical_envelope_byte_length,
        envelope_blob_sha256,
        envelope_byte_length,
        envelope_store_id,
        envelope_object_id,
        envelope_version_id,
        envelope_verifier_id,
        envelope_verified_at_unix_microseconds,
        envelope_verification_evidence_sha256,
        envelope_replica_evidence_sha256,
        verification_receipt_blob_id,
        verification_receipt_object_verification_id,
        verification_receipt_sha256,
        verification_receipt_byte_length,
        verification_receipt_store_id,
        verification_receipt_object_id,
        verification_receipt_version_id,
        verification_receipt_verifier_id,
        verification_receipt_verified_at_unix_microseconds,
        verification_receipt_evidence_sha256,
        verification_receipt_replica_evidence_sha256,
        collection_completed_at_unix,
        signature_algorithm,
        collector_signature_schema_version,
        collector_key_id,
        signature_hex,
        signature_verified_by,
        recorded_at_unix_microseconds
    ) VALUES (
        p_collector_id,
        p_stream_id,
        p_stream_sequence,
        CASE WHEN p_stream_sequence = 1 THEN NULL ELSE p_stream_sequence - 1 END,
        p_previous_envelope_sha256,
        checkpoint.last_entry_hash,
        new_entry_hash,
        p_idempotency_key,
        p_collector_registry_canonical_sha256,
        p_source_registry_canonical_sha256,
        p_verified_at_unix,
        raw_object.blob_id,
        p_raw_object_verification_id,
        raw_object.sha256,
        raw_object.byte_length,
        raw_object.store_id,
        raw_object.object_id,
        raw_object.version_id,
        raw_object.verifier_id,
        raw_object.verified_at_unix_microseconds,
        raw_object.verification_evidence_sha256,
        raw_replica_evidence,
        envelope_object.blob_id,
        p_envelope_object_verification_id,
        p_canonical_envelope_sha256,
        p_canonical_envelope_byte_length,
        envelope_object.sha256,
        envelope_object.byte_length,
        envelope_object.store_id,
        envelope_object.object_id,
        envelope_object.version_id,
        envelope_object.verifier_id,
        envelope_object.verified_at_unix_microseconds,
        envelope_object.verification_evidence_sha256,
        envelope_replica_evidence,
        receipt_object.blob_id,
        p_verification_receipt_object_verification_id,
        receipt_object.sha256,
        receipt_object.byte_length,
        receipt_object.store_id,
        receipt_object.object_id,
        receipt_object.version_id,
        receipt_object.verifier_id,
        receipt_object.verified_at_unix_microseconds,
        receipt_object.verification_evidence_sha256,
        receipt_replica_evidence,
        p_collection_completed_at_unix,
        p_signature_algorithm,
        p_collector_signature_schema_version,
        p_collector_key_id,
        p_signature_hex,
        verifier_principal,
        recorded_at_micros
    );

    UPDATE ergenekon_acquisition.acquisition_stream_checkpoint AS stream_checkpoint
       SET last_sequence = p_stream_sequence,
           last_envelope_sha256 = p_canonical_envelope_sha256,
           last_entry_hash = new_entry_hash,
           updated_at = clock_timestamp()
     WHERE stream_checkpoint.collector_id = p_collector_id
       AND stream_checkpoint.stream_id = p_stream_id
       AND stream_checkpoint.last_sequence = checkpoint.last_sequence
       AND stream_checkpoint.last_envelope_sha256
            IS NOT DISTINCT FROM checkpoint.last_envelope_sha256
       AND stream_checkpoint.last_entry_hash = checkpoint.last_entry_hash;

    GET DIAGNOSTICS updated_rows = ROW_COUNT;
    IF updated_rows <> 1 THEN
        RAISE EXCEPTION USING
            ERRCODE = '40001',
            MESSAGE = 'acquisition checkpoint changed during append';
    END IF;

    appended_sequence := p_stream_sequence;
    appended_entry_hash := new_entry_hash;
    was_replay := false;
    RETURN NEXT;
END;
$function$;

-- PostgreSQL grants EXECUTE on new functions and USAGE on new types to PUBLIC by
-- default. This boundary is fail-closed: deployment explicitly grants only the
-- append function and required types to its dedicated runtime role.
-- PostgreSQL yeni fonksiyon/type erisimini varsayilan olarak PUBLIC'e verebilir.
-- Bu sinir fail-closed'dur; deployment yalniz gerekli erisimleri acikca verir.
REVOKE ALL ON SCHEMA ergenekon_acquisition FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA ergenekon_acquisition FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA ergenekon_acquisition FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ergenekon_acquisition FROM PUBLIC;
REVOKE USAGE ON TYPE ergenekon_acquisition.sha256_hex FROM PUBLIC;
REVOKE USAGE ON TYPE ergenekon_acquisition.ed25519_signature_hex FROM PUBLIC;
REVOKE USAGE ON TYPE ergenekon_acquisition.opaque_id FROM PUBLIC;

COMMIT;
