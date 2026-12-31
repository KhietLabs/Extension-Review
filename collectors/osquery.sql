-- ER / er_extensions_v1 ; verify the columns in .schema chrome_extensions first.
-- Schedule as a snapshot. Preserve the envelope including hostIdentifier and unixTime.
SELECT browser_type, uid, profile, profile_path, referenced_identifier, identifier,
       name, version, path, referenced, state, from_webstore, install_time,
       install_timestamp, update_url, manifest_hash, permissions_json,
       optional_permissions_json, manifest_json
FROM chrome_extensions
WHERE browser_type IN ('chrome','edge');
