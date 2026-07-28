-- Integration/negative tests for acquisition-ledger migration 0001.
-- Edinim-defteri migration 0001 icin entegrasyon/negatif testler.
--
-- Run only against a disposable database after applying the migration. The test
-- requires an empty ledger and rolls back all fixtures when it succeeds.
-- Yalniz migration uygulanmis gecici ve bos bir veritabaninda calistirin. Basarili
-- test tum fixture'lari geri alir.

\set ON_ERROR_STOP on

BEGIN;

DO $test$
BEGIN
    IF EXISTS (SELECT 1 FROM ergenekon_acquisition.raw_blob)
       OR EXISTS (SELECT 1 FROM ergenekon_acquisition.object_replica)
       OR EXISTS (SELECT 1 FROM ergenekon_acquisition.object_verification)
       OR EXISTS (SELECT 1 FROM ergenekon_acquisition.acquisition_envelope)
       OR EXISTS (SELECT 1 FROM ergenekon_acquisition.acquisition_stream_checkpoint)
    THEN
        RAISE EXCEPTION 'test requires a clean acquisition schema';
    END IF;

    IF has_schema_privilege('public', 'ergenekon_acquisition', 'USAGE') THEN
        RAISE EXCEPTION 'PUBLIC unexpectedly has acquisition schema usage';
    END IF;

    IF has_table_privilege(
        'public',
        'ergenekon_acquisition.acquisition_envelope',
        'SELECT'
    ) THEN
        RAISE EXCEPTION 'PUBLIC unexpectedly has acquisition ledger SELECT';
    END IF;

    IF has_function_privilege(
        'public',
        'ergenekon_acquisition.append_acquisition_envelope(ergenekon_acquisition.opaque_id,ergenekon_acquisition.opaque_id,bigint,ergenekon_acquisition.opaque_id,ergenekon_acquisition.sha256_hex,ergenekon_acquisition.sha256_hex,bigint,ergenekon_acquisition.sha256_hex,ergenekon_acquisition.sha256_hex,bigint,ergenekon_acquisition.sha256_hex,bigint,ergenekon_acquisition.opaque_id,ergenekon_acquisition.opaque_id,ergenekon_acquisition.opaque_id,uuid,uuid,uuid,bigint,text,integer,ergenekon_acquisition.opaque_id,ergenekon_acquisition.ed25519_signature_hex)',
        'EXECUTE'
    ) THEN
        RAISE EXCEPTION 'PUBLIC unexpectedly has acquisition append EXECUTE';
    END IF;
END;
$test$;

INSERT INTO ergenekon_acquisition.raw_blob (
    blob_id,
    sha256,
    byte_length,
    content_kind
) VALUES
    ('00000000-0000-0000-0000-000000000001', repeat('1', 64), 123, 'provider_payload'),
    ('00000000-0000-0000-0000-000000000002', repeat('2', 64), 256, 'collector_envelope'),
    ('00000000-0000-0000-0000-000000000003', repeat('3', 64), 260, 'collector_envelope'),
    ('00000000-0000-0000-0000-000000000004', repeat('4', 64), 264, 'collector_envelope'),
    ('00000000-0000-0000-0000-000000000005', repeat('5', 64), 99, 'provider_payload'),
    ('00000000-0000-0000-0000-000000000006', repeat('6', 64), 512, 'verified_acquisition_receipt'),
    ('00000000-0000-0000-0000-000000000007', repeat('7', 64), 516, 'verified_acquisition_receipt'),
    ('00000000-0000-0000-0000-000000000008', repeat('8', 64), 520, 'verified_acquisition_receipt');

INSERT INTO ergenekon_acquisition.object_replica (
    replica_id,
    blob_id,
    store_id,
    object_id,
    version_id
) VALUES
    (
        '10000000-0000-0000-0000-000000000001',
        '00000000-0000-0000-0000-000000000001',
        'store-a',
        'sha256.1111111111111111111111111111111111111111111111111111111111111111',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000002',
        '00000000-0000-0000-0000-000000000002',
        'store-a',
        'sha256.2222222222222222222222222222222222222222222222222222222222222222',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000003',
        '00000000-0000-0000-0000-000000000003',
        'store-a',
        'sha256.3333333333333333333333333333333333333333333333333333333333333333',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000004',
        '00000000-0000-0000-0000-000000000004',
        'store-a',
        'sha256.4444444444444444444444444444444444444444444444444444444444444444',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000005',
        '00000000-0000-0000-0000-000000000005',
        'store-a',
        'sha256.5555555555555555555555555555555555555555555555555555555555555555',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000006',
        '00000000-0000-0000-0000-000000000006',
        'store-a',
        'sha256.6666666666666666666666666666666666666666666666666666666666666666',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000007',
        '00000000-0000-0000-0000-000000000007',
        'store-a',
        'sha256.7777777777777777777777777777777777777777777777777777777777777777',
        'version-1'
    ),
    (
        '10000000-0000-0000-0000-000000000008',
        '00000000-0000-0000-0000-000000000008',
        'store-a',
        'sha256.8888888888888888888888888888888888888888888888888888888888888888',
        'version-1'
    );

INSERT INTO ergenekon_acquisition.object_verification (
    verification_id,
    replica_id,
    outcome,
    observed_sha256,
    observed_byte_length,
    verifier_id,
    verification_evidence_sha256
) VALUES
    (
        '20000000-0000-0000-0000-000000000001',
        '10000000-0000-0000-0000-000000000001',
        'verified',
        repeat('1', 64),
        123,
        'object-verifier-a',
        repeat('a', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000002',
        '10000000-0000-0000-0000-000000000002',
        'verified',
        repeat('2', 64),
        256,
        'object-verifier-a',
        repeat('b', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000003',
        '10000000-0000-0000-0000-000000000003',
        'verified',
        repeat('3', 64),
        260,
        'object-verifier-a',
        repeat('c', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000004',
        '10000000-0000-0000-0000-000000000004',
        'verified',
        repeat('4', 64),
        264,
        'object-verifier-a',
        repeat('d', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000005',
        '10000000-0000-0000-0000-000000000005',
        'rejected',
        repeat('5', 64),
        99,
        'object-verifier-a',
        repeat('e', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000006',
        '10000000-0000-0000-0000-000000000006',
        'verified',
        repeat('6', 64),
        512,
        'object-verifier-a',
        repeat('f', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000007',
        '10000000-0000-0000-0000-000000000007',
        'verified',
        repeat('7', 64),
        516,
        'object-verifier-a',
        repeat('9', 64)
    ),
    (
        '20000000-0000-0000-0000-000000000008',
        '10000000-0000-0000-0000-000000000008',
        'verified',
        repeat('8', 64),
        520,
        'object-verifier-a',
        repeat('0', 64)
    );

DO $test$
DECLARE
    zero_hash constant text := repeat('0', 64);
    canonical_envelope_1 constant text := repeat('a', 64);
    canonical_envelope_2 constant text := repeat('b', 64);
    canonical_envelope_3 constant text := repeat('c', 64);
    collector_registry_hash constant text := repeat('d', 64);
    source_registry_hash constant text := repeat('e', 64);
    first_hash text;
    second_hash text;
    replay_hash text;
    expected_raw_replica_evidence text;
    changed_raw_replica_evidence text;
    raw_verification_time bigint;
    replayed boolean;
    row_count bigint;
    tampered_column text;
BEGIN
    -- Canonical digest spellings and opaque object handles fail closed.
    -- Kanonik ozet yazimi ve opak nesne tutamaklari fail-closed davranir.
    BEGIN
        INSERT INTO ergenekon_acquisition.raw_blob (
            blob_id,
            sha256,
            byte_length,
            content_kind
        ) VALUES (
            '00000000-0000-0000-0000-000000000099',
            repeat('A', 64),
            1,
            'provider_payload'
        );
        RAISE EXCEPTION 'uppercase digest was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    BEGIN
        INSERT INTO ergenekon_acquisition.object_replica (
            replica_id,
            blob_id,
            store_id,
            object_id,
            version_id
        ) VALUES (
            '10000000-0000-0000-0000-000000000099',
            '00000000-0000-0000-0000-000000000001',
            'store-a',
            's3://bucket/object',
            'version-1'
        );
        RAISE EXCEPTION 'URL/path-shaped object identifier was accepted';
    EXCEPTION
        WHEN check_violation THEN NULL;
    END;

    -- A row labelled verified must match the referenced blob exactly.
    -- verified etiketli satir bagli blob ile tam olarak eslesmelidir.
    BEGIN
        INSERT INTO ergenekon_acquisition.object_verification (
            verification_id,
            replica_id,
            outcome,
            observed_sha256,
            observed_byte_length,
            verifier_id,
            verification_evidence_sha256
        ) VALUES (
            '20000000-0000-0000-0000-000000000099',
            '10000000-0000-0000-0000-000000000001',
            'verified',
            repeat('f', 64),
            123,
            'object-verifier-a',
            repeat('1', 64)
        );
        RAISE EXCEPTION 'mismatching successful verification was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    -- Genesis append.
    SELECT appended_entry_hash, was_replay
      INTO first_hash, replayed
      FROM ergenekon_acquisition.append_acquisition_envelope(
          'collector-a',
          'feed-main',
          1,
          'request-1',
          NULL,
          canonical_envelope_1,
          2048,
          collector_registry_hash,
          source_registry_hash,
          110,
          repeat('1', 64),
          123,
          'store-a',
          'sha256.1111111111111111111111111111111111111111111111111111111111111111',
          'version-1',
          '20000000-0000-0000-0000-000000000001',
          '20000000-0000-0000-0000-000000000002',
          '20000000-0000-0000-0000-000000000006',
          100,
          'ed25519',
          1,
          'collector-key-1',
          repeat('a', 128)
      );

    IF replayed OR first_hash IS NULL OR octet_length(first_hash) <> 64 THEN
        RAISE EXCEPTION 'invalid genesis append result';
    END IF;

    -- Correct next entry.
    SELECT appended_entry_hash, was_replay
      INTO second_hash, replayed
      FROM ergenekon_acquisition.append_acquisition_envelope(
          'collector-a',
          'feed-main',
          2,
          'request-2',
          canonical_envelope_1,
          canonical_envelope_2,
          2050,
          collector_registry_hash,
          source_registry_hash,
          111,
          repeat('1', 64),
          123,
          'store-a',
          'sha256.1111111111111111111111111111111111111111111111111111111111111111',
          'version-1',
          '20000000-0000-0000-0000-000000000001',
          '20000000-0000-0000-0000-000000000003',
          '20000000-0000-0000-0000-000000000007',
          101,
          'ed25519',
          1,
          'collector-key-1',
          repeat('b', 128)
      );

    IF replayed OR second_hash IS NULL OR second_hash = first_hash THEN
        RAISE EXCEPTION 'invalid second append result';
    END IF;

    -- An exact retry remains idempotent after the stream head advances.
    -- Akis basi ilerledikten sonra da tam tekrar idempotent kalir.
    SELECT appended_entry_hash, was_replay
      INTO replay_hash, replayed
      FROM ergenekon_acquisition.append_acquisition_envelope(
          'collector-a',
          'feed-main',
          1,
          'request-1',
          NULL,
          canonical_envelope_1,
          2048,
          collector_registry_hash,
          source_registry_hash,
          110,
          repeat('1', 64),
          123,
          'store-a',
          'sha256.1111111111111111111111111111111111111111111111111111111111111111',
          'version-1',
          '20000000-0000-0000-0000-000000000001',
          '20000000-0000-0000-0000-000000000002',
          '20000000-0000-0000-0000-000000000006',
          100,
          'ed25519',
          1,
          'collector-key-1',
          repeat('a', 128)
      );

    IF NOT replayed OR replay_hash IS DISTINCT FROM first_hash THEN
        RAISE EXCEPTION 'exact idempotent retry did not return the original entry';
    END IF;

    -- Same idempotency key with a changed signed registry binding is a conflict.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              1,
              'request-1',
              NULL,
              canonical_envelope_1,
              2048,
              collector_registry_hash,
              repeat('f', 64),
              110,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000002',
              '20000000-0000-0000-0000-000000000006',
              100,
              'ed25519',
              1,
              'collector-key-1',
              repeat('a', 128)
          );
        RAISE EXCEPTION 'conflicting idempotency replay was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    -- The Rust verifier permits at most +300 seconds of attestation clock skew.
    -- Rust dogrulayicisi en fazla +300 saniye tasdik saat sapmasina izin verir.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-skew-ok',
              'feed-main',
              1,
              'request-skew-ok',
              NULL,
              repeat('f', 64),
              2048,
              collector_registry_hash,
              source_registry_hash,
              100,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000002',
              '20000000-0000-0000-0000-000000000006',
              400,
              'ed25519',
              1,
              'collector-key-1',
              repeat('d', 128)
          );
        RAISE EXCEPTION USING
            ERRCODE = 'ZX001',
            MESSAGE = 'accepted-clock-skew-test-rollback';
    EXCEPTION
        WHEN SQLSTATE 'ZX001' THEN NULL;
    END;

    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-skew-bad',
              'feed-main',
              1,
              'request-skew-bad',
              NULL,
              repeat('f', 64),
              2048,
              collector_registry_hash,
              source_registry_hash,
              100,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000002',
              '20000000-0000-0000-0000-000000000006',
              401,
              'ed25519',
              1,
              'collector-key-1',
              repeat('d', 128)
          );
        RAISE EXCEPTION 'clock skew above 300 seconds was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-schema-bad',
              'feed-main',
              1,
              'request-schema-bad',
              NULL,
              repeat('f', 64),
              2048,
              collector_registry_hash,
              source_registry_hash,
              100,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000002',
              '20000000-0000-0000-0000-000000000006',
              100,
              'ed25519',
              2,
              'collector-key-1',
              repeat('d', 128)
          );
        RAISE EXCEPTION 'unsupported signature schema version was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    -- The same signed envelope cannot be appended again under a fresh key.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              3,
              'request-envelope-replay',
              canonical_envelope_2,
              canonical_envelope_2,
              2050,
              collector_registry_hash,
              source_registry_hash,
              111,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000003',
              '20000000-0000-0000-0000-000000000007',
              101,
              'ed25519',
              1,
              'collector-key-1',
              repeat('b', 128)
          );
        RAISE EXCEPTION 'same envelope digest was appended twice';
    EXCEPTION
        WHEN unique_violation THEN NULL;
    END;

    -- Fork: sequence 2 is already the sole child of entry 1.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              2,
              'request-fork',
              canonical_envelope_1,
              canonical_envelope_3,
              2052,
              collector_registry_hash,
              source_registry_hash,
              112,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000004',
              '20000000-0000-0000-0000-000000000008',
              102,
              'ed25519',
              1,
              'collector-key-1',
              repeat('c', 128)
          );
        RAISE EXCEPTION 'fork was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    -- Gap: checkpoint expects sequence 3, not 4.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              4,
              'request-gap',
              canonical_envelope_2,
              canonical_envelope_3,
              2052,
              collector_registry_hash,
              source_registry_hash,
              112,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000004',
              '20000000-0000-0000-0000-000000000008',
              102,
              'ed25519',
              1,
              'collector-key-1',
              repeat('c', 128)
          );
        RAISE EXCEPTION 'sequence gap was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    -- Broken signed-chain parent at the otherwise correct sequence.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              3,
              'request-broken-prev',
              repeat('f', 64),
              canonical_envelope_3,
              2052,
              collector_registry_hash,
              source_registry_hash,
              112,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000004',
              '20000000-0000-0000-0000-000000000008',
              102,
              'ed25519',
              1,
              'collector-key-1',
              repeat('c', 128)
          );
        RAISE EXCEPTION 'broken previous hash was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    -- A rejected/unverified provider object cannot enter the ledger.
    BEGIN
        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              3,
              'request-unverified',
              canonical_envelope_2,
              canonical_envelope_3,
              2052,
              collector_registry_hash,
              source_registry_hash,
              112,
              repeat('5', 64),
              99,
              'store-a',
              'sha256.5555555555555555555555555555555555555555555555555555555555555555',
              'version-1',
              '20000000-0000-0000-0000-000000000005',
              '20000000-0000-0000-0000-000000000004',
              '20000000-0000-0000-0000-000000000008',
              102,
              'ed25519',
              1,
              'collector-key-1',
              repeat('c', 128)
          );
        RAISE EXCEPTION 'unverified provider object was accepted';
    EXCEPTION
        WHEN SQLSTATE '22023' THEN NULL;
    END;

    SELECT count(*) INTO row_count
      FROM ergenekon_acquisition.acquisition_envelope;
    IF row_count <> 2 THEN
        RAISE EXCEPTION 'negative append changed immutable ledger row count';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM ergenekon_acquisition.acquisition_envelope
         WHERE raw_sha256 <> repeat('1', 64)
            OR raw_byte_length <> 123
            OR raw_store_id <> 'store-a'
            OR raw_version_id <> 'version-1'
    ) THEN
        RAISE EXCEPTION 'ledger did not bind the exact provider object evidence';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM ergenekon_acquisition.acquisition_envelope
         WHERE stream_sequence = 1
           AND previous_envelope_sha256 IS NULL
           AND previous_entry_hash = zero_hash
           AND canonical_envelope_sha256 = canonical_envelope_1
           AND canonical_envelope_byte_length = 2048
           AND envelope_blob_sha256 = repeat('2', 64)
           AND verification_receipt_sha256 = repeat('6', 64)
    ) OR NOT EXISTS (
        SELECT 1
          FROM ergenekon_acquisition.acquisition_envelope
         WHERE stream_sequence = 2
           AND previous_envelope_sha256 = canonical_envelope_1
           AND previous_entry_hash = first_hash
           AND canonical_envelope_sha256 = canonical_envelope_2
           AND canonical_envelope_byte_length = 2050
           AND envelope_blob_sha256 = repeat('3', 64)
           AND verification_receipt_sha256 = repeat('7', 64)
    ) THEN
        RAISE EXCEPTION 'signed, storage, receipt, or internal chain identities were conflated';
    END IF;

    IF EXISTS (
        SELECT 1
          FROM ergenekon_acquisition.acquisition_envelope
         WHERE collector_registry_canonical_sha256 <> collector_registry_hash
            OR source_registry_canonical_sha256 <> source_registry_hash
            OR signature_verified_by <> session_user::text
            OR collector_signature_schema_version <> 1
    ) THEN
        RAISE EXCEPTION 'registry or trusted verifier provenance was not bound';
    END IF;

    IF NOT EXISTS (
        SELECT 1
          FROM ergenekon_acquisition.acquisition_stream_checkpoint
         WHERE collector_id = 'collector-a'
           AND stream_id = 'feed-main'
           AND last_sequence = 2
           AND last_envelope_sha256 = canonical_envelope_2
           AND last_entry_hash = second_hash
    ) THEN
        RAISE EXCEPTION 'checkpoint does not identify the second ledger entry';
    END IF;

    -- Store/object/version and external verification evidence alter the
    -- domain-separated replica evidence commitment.
    SELECT floor(extract(epoch FROM verified_at) * 1000000)::bigint
      INTO STRICT raw_verification_time
      FROM ergenekon_acquisition.object_verification
     WHERE verification_id = '20000000-0000-0000-0000-000000000001';

    expected_raw_replica_evidence :=
        ergenekon_acquisition.compute_object_replica_evidence_hash(
            'provider_payload',
            repeat('1', 64),
            123,
            'store-a',
            'sha256.1111111111111111111111111111111111111111111111111111111111111111',
            'version-1',
            'object-verifier-a',
            raw_verification_time,
            repeat('a', 64)
        );

    changed_raw_replica_evidence :=
        ergenekon_acquisition.compute_object_replica_evidence_hash(
            'provider_payload',
            repeat('1', 64),
            123,
            'store-a',
            'sha256.1111111111111111111111111111111111111111111111111111111111111111',
            'version-2',
            'object-verifier-a',
            raw_verification_time,
            repeat('a', 64)
        );

    IF expected_raw_replica_evidence = changed_raw_replica_evidence
       OR EXISTS (
            SELECT 1
             FROM ergenekon_acquisition.acquisition_envelope
             WHERE raw_replica_evidence_sha256
                    <> expected_raw_replica_evidence
                OR raw_verifier_id <> 'object-verifier-a'
                OR raw_verified_at_unix_microseconds <> raw_verification_time
       )
    THEN
        RAISE EXCEPTION 'replica/version evidence commitment is incomplete';
    END IF;

    -- Projection damage is detected before another append is considered.
    BEGIN
        UPDATE ergenekon_acquisition.acquisition_stream_checkpoint
           SET last_entry_hash = first_hash
         WHERE collector_id = 'collector-a'
           AND stream_id = 'feed-main';

        PERFORM *
          FROM ergenekon_acquisition.append_acquisition_envelope(
              'collector-a',
              'feed-main',
              3,
              'request-after-damaged-checkpoint',
              canonical_envelope_2,
              canonical_envelope_3,
              2052,
              collector_registry_hash,
              source_registry_hash,
              112,
              repeat('1', 64),
              123,
              'store-a',
              'sha256.1111111111111111111111111111111111111111111111111111111111111111',
              'version-1',
              '20000000-0000-0000-0000-000000000001',
              '20000000-0000-0000-0000-000000000004',
              '20000000-0000-0000-0000-000000000008',
              102,
              'ed25519',
              1,
              'collector-key-1',
              repeat('c', 128)
          );
        RAISE EXCEPTION 'damaged checkpoint was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    -- Simulate a table owner bypassing the runtime UPDATE trigger while leaving
    -- entry_hash and the stored replica commitment untouched. Every one of the
    -- three head-object commitments must be rebuilt from its snapshots.
    -- Runtime UPDATE trigger'i atlanmis olsa bile uc head taahhudu yeniden kurulur.
    FOREACH tampered_column IN ARRAY ARRAY[
        'raw_version_id',
        'envelope_version_id',
        'verification_receipt_version_id'
    ]
    LOOP
        BEGIN
            EXECUTE
                'ALTER TABLE ergenekon_acquisition.acquisition_envelope '
                'DISABLE TRIGGER acquisition_envelope_reject_update_delete';

            EXECUTE format(
                'UPDATE ergenekon_acquisition.acquisition_envelope '
                'SET %I = $1::ergenekon_acquisition.opaque_id '
                'WHERE collector_id = $2::ergenekon_acquisition.opaque_id '
                'AND stream_id = $3::ergenekon_acquisition.opaque_id '
                'AND stream_sequence = 2',
                tampered_column
            ) USING 'tampered-version', 'collector-a', 'feed-main';

            EXECUTE
                'ALTER TABLE ergenekon_acquisition.acquisition_envelope '
                'ENABLE TRIGGER acquisition_envelope_reject_update_delete';

            PERFORM *
              FROM ergenekon_acquisition.append_acquisition_envelope(
                  'collector-a',
                  'feed-main',
                  3,
                  'request-after-replica-snapshot-damage',
                  canonical_envelope_2,
                  canonical_envelope_3,
                  2052,
                  collector_registry_hash,
                  source_registry_hash,
                  112,
                  repeat('1', 64),
                  123,
                  'store-a',
                  'sha256.1111111111111111111111111111111111111111111111111111111111111111',
                  'version-1',
                  '20000000-0000-0000-0000-000000000001',
                  '20000000-0000-0000-0000-000000000004',
                  '20000000-0000-0000-0000-000000000008',
                  102,
                  'ed25519',
                  1,
                  'collector-key-1',
                  repeat('c', 128)
              );
            RAISE EXCEPTION '% snapshot damage was accepted', tampered_column;
        EXCEPTION
            WHEN SQLSTATE '55000' THEN
                IF SQLERRM IS DISTINCT FROM
                    'checkpoint head replica evidence does not match its immutable snapshots'
                THEN
                    RAISE;
                END IF;
        END;
    END LOOP;

    -- Append-only guards reject row mutation, deletion, and truncation.
    BEGIN
        UPDATE ergenekon_acquisition.acquisition_envelope
           SET entry_hash = repeat('e', 64)
         WHERE collector_id = 'collector-a'
           AND stream_id = 'feed-main'
           AND stream_sequence = 1;
        RAISE EXCEPTION 'ledger mutation was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        DELETE FROM ergenekon_acquisition.acquisition_envelope
         WHERE collector_id = 'collector-a'
           AND stream_id = 'feed-main'
           AND stream_sequence = 1;
        RAISE EXCEPTION 'ledger deletion was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        TRUNCATE TABLE ergenekon_acquisition.acquisition_envelope;
        RAISE EXCEPTION 'ledger truncation was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        DELETE FROM ergenekon_acquisition.raw_blob
         WHERE blob_id = '00000000-0000-0000-0000-000000000001';
        RAISE EXCEPTION 'raw blob metadata deletion was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        UPDATE ergenekon_acquisition.object_replica
           SET version_id = 'version-2'
         WHERE replica_id = '10000000-0000-0000-0000-000000000001';
        RAISE EXCEPTION 'object replica mutation was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        DELETE FROM ergenekon_acquisition.object_replica
         WHERE replica_id = '10000000-0000-0000-0000-000000000001';
        RAISE EXCEPTION 'object replica deletion was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        -- Include every referencing evidence relation so FK prechecks do not
        -- mask the append-only BEFORE TRUNCATE guards.
        TRUNCATE TABLE
            ergenekon_acquisition.object_replica,
            ergenekon_acquisition.object_verification,
            ergenekon_acquisition.acquisition_envelope;
        RAISE EXCEPTION 'object replica truncation was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        UPDATE ergenekon_acquisition.object_verification
           SET verification_evidence_sha256 = repeat('f', 64)
         WHERE verification_id = '20000000-0000-0000-0000-000000000001';
        RAISE EXCEPTION 'object verification mutation was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        DELETE FROM ergenekon_acquisition.object_verification
         WHERE verification_id = '20000000-0000-0000-0000-000000000001';
        RAISE EXCEPTION 'object verification deletion was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    BEGIN
        TRUNCATE TABLE
            ergenekon_acquisition.object_verification,
            ergenekon_acquisition.acquisition_envelope;
        RAISE EXCEPTION 'object verification truncation was accepted';
    EXCEPTION
        WHEN SQLSTATE '55000' THEN NULL;
    END;

    RAISE NOTICE 'acquisition ledger migration 0001 tests passed';
END;
$test$;

ROLLBACK;
