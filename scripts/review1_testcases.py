"""Builds docs/review1/test_cases.md from a real pytest run (JUnit XML).

Each functional test case maps one test (parametrised cases grouped) to the user story and
acceptance criterion it checks. The "Actual" column is copied from this run, never typed.
Run: python scripts/review1_testcases.py
"""
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "review1" / "test_cases.md"
XML = ROOT / "docs" / "review1" / "pytest-junit.xml"

# test name -> (story, AC, input / steps, expected)
CASES = {
    "test_empty_root_is_hash_of_empty_string": ("US-02", "AC3", "Empty log, SHA-256 and SHA-384", "Root = hash of the empty string (RFC 9162)"),
    "test_single_leaf_root_is_leaf_hash": ("US-02", "AC3", "Log with one entry, SHA-256 and SHA-384", "Root = leaf hash H(0x00 || entry)"),
    "test_two_leaf_root_matches_rfc_formula": ("US-02", "AC3", "Log with two entries, SHA-256 and SHA-384", "Root = H(0x01 || leaf0 || leaf1)"),
    "test_default_hash_is_sha384": ("US-02", "AC3", "Default log", "Hash is SHA-384: 48-byte roots and proof nodes (quantum collision margin)"),
    "test_proofs_do_not_verify_under_the_other_hash": ("US-02", "AC1", "SHA-384 proofs checked with SHA-256 and the reverse", "Every mixed-hash check is refused"),
    "test_every_inclusion_proof_verifies": ("US-02", "AC1", "Every entry of every tree size 1..64", "Every inclusion proof verifies"),
    "test_tampered_inclusion_proofs_fail": ("US-02", "AC2", "Every proof with its root, leaf or index changed (7 tree sizes)", "Verification fails"),
    "test_impossible_inclusion_requests_raise": ("US-02", "AC2", "Index = size, negative index, size beyond the log", "Request is refused with an error"),
    "test_verifiers_reject_out_of_range_sizes": ("US-02/US-03", "AC2", "Out-of-range sizes given to the verifiers", "Verifiers return false"),
    "test_every_consistency_proof_verifies": ("US-03", "AC1", "Every pair m <= n up to 64", "Every consistency proof verifies"),
    "test_tampered_consistency_proofs_fail": ("US-03", "AC3", "Consistency proofs with an old/new root or a proof node changed (6 pairs)", "Verification fails"),
    "test_rewriting_history_breaks_consistency": ("US-03", "AC2", "Second log with an earlier entry changed", "Consistency fails"),
    "test_impossible_consistency_requests_raise": ("US-03", "AC3", "m = 0, m > n, n beyond log size", "Request is refused with an error"),
    "test_issue_signs_logs_and_verifies": ("US-01", "AC1", "Issue a receipt into a log", "Signature and inclusion both verify"),
    "test_any_changed_field_fails": ("US-01", "AC2", "Receipt with document, session, time, index or signature changed", "Verification fails for each field"),
    "test_wrong_key_fails": ("US-01", "AC3", "Verify with another public key", "Verification fails"),
    "test_signature_by_right_key_but_wrong_key_id_fails": ("US-01", "AC3", "Valid signature but key ID of another key", "Verification fails"),
    "test_key_id_is_sha384_of_algorithm_and_key": ("US-01", "AC3", "Key ID of an ML-DSA key", "48 bytes, equal to SHA-384(alg || 0x00 || key)"),
    "test_receipt_naming_its_key_by_the_old_sha256_id_is_refused": ("US-01", "AC3", "Valid signature, key named by its old SHA-256 ID", "Verification fails"),
    "test_tree_head_and_cosignature_with_old_sha256_key_ids_are_refused": ("US-04", "AC2/AC3", "Tree head and cosignature naming keys by old SHA-256 IDs", "Both refused"),
    "test_database_with_old_sha256_key_ids_is_refused_with_a_reason": ("US-24", "AC2", "Database with SHA-256 key IDs in witnesses, tree heads or releases", "Server refuses to open it and says why"),
    "test_unknown_algorithm_fails": ("US-01", "AC3", "Receipt naming an unknown algorithm", "Verification fails"),
    "test_encoding_has_unambiguous_field_boundaries": ("US-01", "AC4", "Two receipts whose fields concatenate to the same string", "Encodings differ"),
    "test_inclusion_must_match_index_and_content": ("US-01", "AC1", "Proof of another entry; validly signed receipt never logged", "verify_logged fails for both"),
    "test_receipt_still_verifies_after_log_grows": ("US-01", "AC1", "Log grows after the receipt is issued", "Receipt still verifies in the larger tree"),
    "test_bad_input_is_refused": ("US-01", "AC4", "Negative time, 2000-byte field, text instead of bytes", "Issue is refused"),
    "test_logged_receipt_with_bad_signature_fails": ("US-01", "AC2", "Receipt present in the log but with a bad signature", "verify_logged fails"),
    "test_honest_growth_is_cosigned_and_meets_quorum": ("US-04/US-05", "AC1/AC4", "Log grows honestly; operator signs; 3 witnesses cosign", "Cosigned head meets quorum k = 3"),
    "test_bad_operator_signature_is_refused": ("US-04", "AC2/AC3", "Tree head with a bad operator signature", "Witness refuses to cosign"),
    "test_rollback_is_refused": ("US-05", "AC1", "Smaller tree after a larger one was cosigned", "Witness refuses (rollback)"),
    "test_fork_is_refused": ("US-05", "AC3", "Larger tree that does not extend the last head", "Witness refuses (consistency fails)"),
    "test_equivocation_is_kept_as_evidence": ("US-05", "AC2", "Two different roots for the same size", "Refused; both heads kept as evidence"),
    "test_quorum_counts_distinct_known_valid_witnesses": ("US-05", "AC4", "Repeated, unknown and forged cosignatures", "Only distinct known valid witnesses count"),
    "test_quorum_rule": ("US-05", "AC5", "(n, k, f) combinations incl. boundary cases", "quorum_ok true only when 1 <= k <= n and 2k - n > f"),
    "test_valid_evidence_releases_the_key": ("US-06", "AC1", "Valid receipt, witnessed head, correct proof", "Document key released"),
    "test_forged_receipt_signature_is_refused": ("US-06", "AC2/AC7", "Receipt with zeroed signature", "Refused: receipt signature does not verify"),
    "test_receipt_from_another_signer_is_refused": ("US-06", "AC2", "Receipt signed by a rogue key", "Refused: receipt signature does not verify"),
    "test_editing_the_document_id_breaks_the_signature": ("US-06", "AC2", "Receipt edited to another document", "Refused: receipt signature does not verify"),
    "test_unknown_document_is_refused": ("US-06", "AC3", "Gate holds no key for the document", "Refused: unknown document"),
    "test_too_few_cosignatures_is_refused": ("US-06", "AC4", "Only 1 cosignature, k = 2", "Refused: tree head is not witnessed by a quorum"),
    "test_repeated_cosignature_counts_once": ("US-06", "AC4", "Same cosignature three times", "Refused: tree head is not witnessed by a quorum"),
    "test_tree_head_from_another_operator_is_refused": ("US-06", "AC4", "Tree head signed by another operator", "Refused: tree head is not witnessed by a quorum"),
    "test_receipt_logged_after_the_witnessed_tree_is_refused": ("US-06", "AC5", "Receipt at index 6, witnessed tree of size 6", "Refused: receipt index is outside the witnessed tree"),
    "test_proof_for_another_entry_is_refused": ("US-06", "AC6", "Inclusion proof of entry 0", "Refused: receipt is not included in the witnessed tree"),
    "test_valid_but_unlogged_receipt_is_refused": ("US-06", "AC6", "Correctly signed receipt that was never appended", "Refused: receipt is not included in the witnessed tree"),
    "test_truncated_proof_is_refused": ("US-06", "AC6", "Inclusion proof with its last node removed", "Refused: receipt is not included in the witnessed tree"),
    "test_seeded_set_precision_and_recall": ("US-07", "AC1/AC3/AC5", "Seeded tree: 17 usages in Python, C, Java, Go", "Precision 1.0, recall 1.0 (regression floor)"),
    "test_mentions_in_comments_and_docstrings_are_not_reported": ("US-07", "AC2", "5 decoy mentions in comments and docstrings", "None reported"),
    "test_precision_recall_counts_errors": ("US-07", "AC5", "Ground truth with one item removed / one added", "TP, FP, FN, precision and recall computed correctly"),
    "test_cbom_groups_by_algorithm_with_quantum_class": ("US-07/US-08", "AC4/AC2", "CBOM from the seeded tree", "One component per algorithm, quantum class and NIST level, occurrences listed"),
    "test_cbom_is_deterministic_for_the_same_input": ("US-08", "AC5", "Same input scanned twice", "Identical CBOM"),
    "test_cbom_validates_against_cyclonedx_1_6_and_the_validator_can_fail": ("US-08", "AC1", "CBOM, and a CBOM with an invalid primitive", "First validates against CycloneDX 1.6; second is rejected"),
    "test_signature_verifies_and_any_edit_breaks_it": ("US-08", "AC3/AC4", "Signed CBOM; CBOM with RC4 removed; other key; bad signature", "Only the original verifies"),
    "test_cli_writes_cbom_and_signature": ("US-08", "AC3", "python -m ecdat <seeded> --sign", "CBOM and signature written; signature verifies; 17 findings"),
    "test_demo_releases_once_and_refuses_every_attack": ("US-09", "AC1-AC4", "python -m leaktrace.demo", "Key released once (wrapped to the recipient), 7 attacks refused, no quantum-vulnerable algorithm in the self-scan, signed CBOM written"),
    "test_mlkem_keygen_matches_nist": ("US-10", "AC1", "NIST ACVP ML-KEM-768/1024 keyGen vectors (25 each)", "Encapsulation and decapsulation keys match NIST byte for byte"),
    "test_mldsa_keygen_matches_nist": ("US-10", "AC1", "NIST ACVP ML-DSA-65/87 keyGen vectors (25 each)", "Public keys match NIST byte for byte"),
    "test_mldsa_sigver_matches_nist": ("US-10", "AC1", "NIST ACVP ML-DSA-65/87 sigVer vectors (15 each, valid and modified)", "Every verdict matches NIST's expected result"),
    "test_wrap_applies_the_fips203_encapsulation_key_check": ("US-10", "AC1", "NIST ACVP ML-KEM encapsulation-key check vectors (10 each)", "Malformed keys are refused, valid keys accepted"),
    "test_hkdf_sha256_matches_rfc5869_test_case_1": ("US-10", "AC1", "RFC 5869 HKDF-SHA-256 test case 1", "Output key matches the RFC (library and independent implementation)"),
    "test_sizes_match_fips204": ("US-10", "AC1", "ML-DSA-65/87 keys and signatures", "Sizes match FIPS 204"),
    "test_wrap_round_trip_and_tampering": ("US-10", "AC1", "Wrapped key with ciphertext, nonce, body or receipt changed", "Unwrap refuses every changed field"),
    "test_wrap_refuses_mismatched_parameter_sets": ("US-10", "AC1", "768 wrap given to a 1024 recipient, relabelled set, unknown set", "Refused"),
    "test_key_encryption_key_is_bound_to_parameter_set_and_kem_ciphertext": ("US-10", "AC1", "Same shared secret, different set or KEM ciphertext", "Different key-encryption keys"),
    "test_mldsa_receipts_log_and_gate_release_a_wrapped_key": ("US-10", "AC3", "ML-DSA receipts through log, witnesses and gate", "Key released wrapped; recipient unwraps it"),
    "test_unrenewed_evidence_lapses_at_its_signature_deadline": ("US-17", "AC1", "Record never renewed", "Sound before its signature deadline, refused after"),
    "test_timestamp_renewal_keeps_evidence_sound_to_the_horizon": ("US-17", "AC1", "Planner run one year before an Ed25519 deadline", "Timestamp renewal; no uncovered year until the renewal's own deadline"),
    "test_expiring_hash_triggers_rehash_and_needs_the_content": ("US-17", "AC1", "SHA-1 evidence with and without its content", "Rehash renewal; without content reported and refused"),
    "test_timestamp_over_an_expired_hash_is_refused": ("US-17", "AC2", "Schedule unaware of a weak hash renews by timestamp only", "Refused once the hash expires"),
    "test_renewal_after_the_deadline_cannot_repair_evidence": ("US-17", "AC2", "Planner run after the deadline", "Record reported as lapsed"),
    "test_renewal_with_an_at_risk_algorithm_is_refused": ("US-17", "AC1", "Renewal signer or hash itself near its deadline", "Planner refuses"),
    "test_unmapped_algorithm_is_a_policy_error": ("US-17", "AC1", "Evidence using an algorithm with no deadline", "Planner refuses"),
    "test_one_signature_covers_a_whole_batch": ("US-17", "AC1", "50 records due in one run", "One signature; every record sound"),
    "test_multi_hop_chain_reaches_beyond_the_first_renewal": ("US-17", "AC1", "Three planner runs over 30 years", "Chain stays sound to the horizon, rehash when SHA-256 expires"),
    "test_tampered_renewal_link_is_refused": ("US-17", "AC2", "Renewal link with signature, previous hash, index, time or key changed", "Refused for each field"),
    "test_validly_signed_but_late_renewal_is_refused": ("US-17", "AC2", "Validly signed renewal made after the deadline", "Refused"),
    "test_changed_content_is_refused": ("US-17", "AC2", "Renewed record checked against other content", "Refused"),
    "test_deps_include_the_original_evidence_algorithms": ("US-17", "AC1", "Origin link of a signed receipt", "Dependencies list its hash and signature algorithms"),
    "test_wrong_content_against_an_unrenewed_record_is_refused": ("US-17", "AC2", "Unrenewed record checked against other content", "Refused"),
    "test_rehash_that_bound_other_content_is_refused": ("US-17", "AC2", "Rehash renewal made over other content", "Refused"),
    "test_slhdsa_keygen_matches_nist": ("US-17", "AC1", "NIST ACVP SLH-DSA-SHA2-128s/192s/256s keyGen vectors (10 each)", "Public keys match NIST byte for byte"),
    "test_slhdsa_sigver_matches_nist": ("US-17", "AC1", "NIST ACVP SLH-DSA sigVer vectors (14 each, valid and modified)", "Every verdict matches NIST's expected result"),
    "test_slhdsa_deterministic_signing_matches_nist": ("US-17", "AC1", "NIST ACVP SLH-DSA deterministic sigGen vectors (3 each)", "Signatures match NIST byte for byte"),
    "test_slhdsa_signer_round_trip_and_rejections": ("US-17", "AC1", "Sign and verify; changed message, short signature or key; unknown set; short seeds", "Valid accepted, every change refused"),
    "test_defaults_are_nist_category_5": ("US-10", "AC1", "Default signer, recipient and renewal signer", "ML-DSA-87, ML-KEM-1024 and SLH-DSA-SHA2-256s (NIST category 5)"),
    "test_slhdsa_signing_is_hedged_unless_asked_to_be_deterministic": ("US-17", "AC1", "Same message signed twice", "Hedged signatures differ; deterministic ones match"),
    "test_slhdsa_renewal_keeps_evidence_sound_and_refuses_a_forged_batch": ("US-17", "AC1-AC2", "SLH-DSA renewal of SHA-1 evidence; then a zeroed signature", "Sound to the horizon; forged batch refused"),
    "test_no_classical_signature_left_in_leaktrace": ("US-10", "AC2", "ECDAT self-scan of LeakTrace", "No quantum-vulnerable algorithm found"),
    "test_exact_copy_matches_fully": ('US-19', 'AC1', 'Exact copy of a registered document', 'Matched to the right document, containment 1.0'),
    "test_reformatted_copy_matches": ('US-19', 'AC1', 'Copy in upper case, new line breaks, extra footer', 'Matched, containment ≥ 0.95'),
    "test_partial_excerpt_matches": ('US-19', 'AC1', '400-character excerpt from the middle', 'Only the right document matched, containment ≥ 0.9'),
    "test_retyped_copy_with_typos_matches": ('US-19', 'AC1', 'Copy retyped with 2% character errors', 'Matched, containment ≥ 0.5'),
    "test_heavy_noise_is_not_reported": ('US-19', 'AC2', 'Copy with 30% character errors', 'Not reported'),
    "test_unrelated_text_is_not_matched": ('US-19', 'AC2', 'Unrelated document', 'Not reported'),
    "test_too_short_suspect_is_not_judged": ('US-19', 'AC2', '15-character snippet', 'Not judged'),
    "test_too_short_document_is_refused": ('US-19', 'AC2', 'Registering a 4-character document', 'Refused'),
    "test_fingerprint_ignores_case_spacing_and_punctuation": ('US-19', 'AC1', 'Same sentence with different case and punctuation', 'Same fingerprint'),
    "test_finding_is_logged_and_provable": ('US-20', 'AC1', 'Found copy recorded', 'Entry in the log with a valid inclusion proof'),
    "test_swapped_copy_does_not_verify": ('US-20', 'AC2', 'Changed copy, document, source or time', 'Inclusion check fails'),
    "test_entry_is_domain_separated": ('US-20', 'AC1', 'Finding entry', 'Starts with the leakwatch finding tag'),
    "test_negative_time_is_refused": ('US-20', 'AC1', 'Negative timestamp', 'Refused'),
    "test_crawl_honours_robots_txt": ('US-19', 'AC3', 'Page disallowed by robots.txt', 'Not requested'),
    "test_crawl_refuses_http_and_credentials": ('US-19', 'AC3', 'http URL and URL with user:password', 'Not requested'),
    "test_crawl_stays_out_when_robots_is_access_controlled": ('US-19', 'AC3', 'robots.txt answers 403', 'Site not crawled'),
    "test_crawl_skips_failed_pages": ('US-19', 'AC3', 'Page answers 500', 'Skipped'),
    "test_scan_logs_only_matching_pages": ('US-20', 'AC1', 'Two public pages, one a leak', 'Only the leak is matched and logged'),
    "test_copy_in_sync_folder_is_reported_without_content": ('US-23', 'AC3', 'Protected text saved in a Dropbox folder next to an unrelated file', "One finding with the file's SHA-384, no document text"),
    "test_unchanged_files_are_not_read_again": ('US-23', 'AC2', 'Second cycle with no file changes', 'No file read again, no duplicate finding'),
    "test_changed_file_is_read_again": ('US-23', 'AC2', 'File edited between cycles', 'Read again'),
    "test_skips_cycle_on_battery": ('US-23', 'AC2', 'Device on battery', 'Cycle skipped, nothing written'),
    "test_skips_large_hidden_and_non_text_files": ('US-23', 'AC2', 'Oversized, hidden-folder and .jpg files', 'Not read'),
    "test_cpu_duty_cycle_is_respected": ('US-23', 'AC2', 'File takes 0.2 s to check at 5% duty', 'Agent sleeps 3.8 s after it'),
    "test_nothing_written_without_a_finding": ('US-23', 'AC3', 'Only unrelated files', 'Outbox not created'),
    "test_export_holds_fingerprints_not_text": ('US-23', 'AC1', 'Exported fingerprint file', 'No document text in it; still matches'),
    "test_cli_once": ('US-23', 'AC1', 'Command line, one cycle', 'Prints stats with one finding'),
    "test_pmset_output_is_read": ('US-23', 'AC2', 'macOS pmset output on battery, on AC, empty, UPS', 'Battery / mains / unknown / unknown'),
    "test_copy_inside_a_docx_is_reported": ('US-23', 'AC1', 'Protected text inside a Word file; another Word file', 'One finding for the copy, hash not content'),
    "test_broken_or_fake_docx_is_skipped": ('US-23', 'AC2', 'Plain text named .docx; zip without document.xml', 'Both skipped, no finding, no crash'),
    "test_service_files_run_at_lowest_priority_without_the_token": ('US-23', 'AC2', 'Print systemd and launchd services', 'Nice 19, idle or low-priority I/O, 5% CPU cap; token not in the file'),
    "test_unknown_service_kind_is_refused": ('US-23', 'AC2', 'Service kind cron', 'Refused'),
    "test_token_file_is_used_for_the_server": ('US-23', 'AC1', 'Device token from an owner-only file', 'That token is sent to the server'),
    "test_everything_about_a_person_is_on_their_timeline": ('US-24', 'AC1', "Two people; one document released to both; a copy found on Alice's laptop", "Alice's timeline shows account, release, device, finding; Bob's shows only his own"),
    "test_every_event_is_in_the_log_and_survives_restart": ('US-24', 'AC2', 'Server restarted', 'Same log size and root'),
    "test_failed_operation_leaves_no_trace": ('US-24', 'AC2', 'Release of an unknown document; duplicate account', 'Refused, nothing logged'),
    "test_bad_findings_are_refused": ('US-24', 'AC1', 'Finding with bad hash, containment, document or missing fields', 'Refused'),
    "test_device_tokens_are_stored_hashed_and_can_be_revoked": ('US-24', 'AC3', 'Device enrolled, then revoked', 'Token stored only as a hash; revoked token no longer works'),
    "test_admin_routes_need_the_admin_token": ('US-24', 'AC3', 'Admin calls with a wrong or missing token', '401'),
    "test_device_token_cannot_use_admin_routes": ('US-24', 'AC3', 'Device token on an admin route; unknown token on /prints', '401'),
    "test_agent_syncs_findings_to_the_person_account": ('US-24', 'AC4', 'Agent gets fingerprints from the server and finds a copy in OneDrive', "Finding on the device owner's timeline"),
    "test_agent_queues_findings_while_offline_and_sends_later": ('US-24', 'AC4', 'Server unreachable, then back', 'Finding queued, then sent and the queue removed'),
    "test_short_admin_token_is_refused": ('US-24', 'AC3', 'Admin token under 16 characters', 'Server refuses to start'),
    "test_edited_row_breaks_the_log": ('US-24', 'AC2', 'A stored event edited', 'Log check fails'),
    "test_deleted_row_breaks_the_log": ('US-24', 'AC2', 'A stored event deleted', 'Log check fails'),
    "test_release_is_a_signed_receipt_in_the_central_log": ('US-25', 'AC1', 'Document released to Alice', "Signed receipt stored in the log under Alice's account"),
    "test_cosignature_from_unregistered_witness_is_refused": ('US-25', 'AC2', 'Cosignature from a witness the server does not know', 'Refused'),
    "test_full_flow_receipt_witnesses_gate_over_http": ('US-25', 'AC3', 'Release, two witnesses cosign over HTTP, gate check', 'Refused with 1 of 2 cosignatures; key released with 2; later head cosigned with a consistency proof'),
    "test_witness_refuses_a_rewritten_log": ('US-25', 'AC2', 'Server rewrites an old event, then asks for a new cosignature', 'Witness refuses'),
    "test_public_scan_posts_findings_to_the_server": ('US-19', 'AC3', 'Public scan of two pages, one a copy', 'Only the copy is posted to the server'),
    "test_testmark_names_the_recipient_of_a_leaked_copy": ('US-26', 'AC1', "Excerpt of Bob's marked copy", 'Names Bob only; logged as test-only on his timeline; unmarked text names nobody'),
    "test_testmark_is_lost_when_invisible_characters_are_stripped": ('US-26', 'AC2', 'Marked copy with invisible characters removed', 'Nobody named'),
    "test_testmark_does_not_affect_matching": ('US-26', 'AC1', 'Marked copy checked by LeakWatch', 'Still matches fully'),
    "test_people_see_only_the_files_their_role_allows": ('US-27', 'AC1', 'Finance and sales staff list their files', 'Each sees only files shared with their role'),
    "test_opening_an_allowed_file_is_a_signed_logged_release": ('US-27', 'AC2', 'Alice opens a finance file', 'Gets the file; signed receipt on her timeline; log still verifies'),
    "test_refused_access_is_refused_and_logged": ('US-27', 'AC2', 'Bob (sales) opens a finance file', 'Refused; access.denied on his timeline; no release'),
    "test_role_changes_take_effect_and_are_logged": ('US-27', 'AC1', 'Bob moved to finance; then the file restricted to board', 'Access follows each change; change logged'),
    "test_account_without_a_role_opens_nothing": ('US-27', 'AC1', 'Account with no role', 'Sees and opens nothing'),
    "test_files_are_encrypted_at_rest": ('US-27', 'AC3', 'Database contents', 'No document text stored in the clear'),
    "test_binary_file_is_shared_but_not_fingerprinted": ('US-27', 'AC1', 'PDF-like binary file', 'Shared intact; no fingerprints'),
    "test_sharing_over_http_with_person_tokens": ('US-27', 'AC4', 'Two people with their own tokens over HTTP; token revoked', 'Allowed 200, refused 403, person token not admin, revoked token 401'),
    "test_soc_sees_alerts_and_every_lookup_is_logged": ('US-28', 'AC1', 'Refused access and a device finding; SOC reads alerts and a timeline', "Both alerts with names; only newer alerts after since=; each lookup on the analyst's timeline; log check passes"),
    "test_soc_routes_are_soc_only_and_soc_cannot_administer": ('US-28', 'AC3', 'SOC, ordinary user and admin keys on SOC and admin routes', 'SOC 200 on SOC routes; user and admin keys 403; SOC key 401 on admin routes'),
    "test_release_cosign_request_verify_end_to_end": ('US-29', 'AC1', 'leaktrace release, cosign --register, trust, request, verify --k 1', 'VALID, exit 0; request carries the same receipt'),
    "test_verify_refuses_a_head_with_too_few_witnesses": ('US-29', 'AC3', 'verify with k=2 against one cosignature; k=0', 'Quorum not met; k must be at least 1'),
    "test_verify_refuses_edited_evidence": ('US-29', 'AC3', 'Receipt moved to another document, head root rewritten, inclusion proof replaced, head missing', 'Each refused with the matching reason'),
    "test_verify_refuses_keys_from_another_server": ('US-29', 'AC3', "Release checked against another server's distributor key", 'Receipt signature does not verify'),
    "test_trust_refuses_to_replace_pinned_keys_that_changed": ('US-29', 'AC2', 'trust run twice; pinned log key then changed', 'Same keys accepted; changed keys refused, file not overwritten'),
    "test_witness_state_persists_and_an_edited_state_is_refused": ('US-29', 'AC4', 'Witness cosigns after the log grows; saved head then edited', 'Second cosign accepted with consistency proof; edited state refused'),
    "test_server_showing_a_second_history_is_caught_and_the_evidence_kept": ('US-29', 'AC4', 'Second server with the same log key and size but other events', 'Cosign refused; both signed heads kept in the witness state'),
    "test_last_head_survives_a_restart_and_rollback_is_refused": ('US-12', 'AC1', 'Witness restarted, shown a smaller tree, then a larger one with proof', 'Last head remembered; rollback refused; extension cosigned'),
    "test_fork_evidence_is_saved_once_and_verifies": ('US-12', 'AC1', 'Same fork shown on two runs', 'One pair of heads kept, both signatures verify'),
    "test_changed_log_key_is_refused": ('US-12', 'AC1', "Server's log key changes after the witness pinned it", 'Refused'),
    "test_no_cosignature_leaves_when_the_state_cannot_be_saved": ('US-12', 'AC1', 'Disk full while saving witness state', 'Error, no cosignature returned'),
    "test_damaged_state_is_an_error_not_a_fresh_start": ('US-12', 'AC1', 'Empty, incomplete and cut-off state files', 'Each refused'),
    "test_head_file_from_the_earlier_version_is_taken_over": ('US-12', 'AC1', 'State file written by the earlier version', 'Head kept; another log key refused'),
    "test_encrypted_seed_is_stable_and_not_readable_in_the_file": ('US-12', 'AC4', 'Key created with a passphrase, read again', 'Same key; key bytes not in the file'),
    "test_wrong_or_missing_passphrase_never_makes_a_new_key": ('US-12', 'AC4', 'Wrong passphrase, then none', 'Both stop with a reason; key file unchanged'),
    "test_swapped_or_truncated_key_files_are_refused": ('US-12', 'AC4', "Another key's file under this name; cut-off file", 'Both refused'),
    "test_short_passphrase_is_refused": ('US-12', 'AC4', 'Passphrase of 5 characters', 'Refused, nothing written'),
    "test_protect_keys_keeps_the_same_server_identity": ('US-12', 'AC4', 'Plain key folder encrypted, server restarted', 'Same public keys and master key; no plain files left'),
    "test_protect_keys_removes_nothing_when_the_encrypted_file_differs": ('US-12', 'AC4', 'Encrypted file holds a different key', 'Refused; both files kept'),
    "test_key_files_are_owner_only": ('US-12', 'AC4', 'Plain and encrypted key files on Linux/macOS', 'Mode 0600'),
    "test_open_is_role_checked_and_returns_file_and_receipt": ('US-29', 'AC1', 'leaktrace open by a finance and a sales person', 'Finance gets file and receipt; sales refused 403, no file written'),
    "test_admin_commands_need_the_token_and_reject_a_wrong_one": ('US-29', 'AC1', 'Admin command with no token, then a wrong token', 'Stops asking for the token; wrong token 401'),
    "test_plain_http_is_refused_except_localhost": ('US-29', 'AC1', 'Server URL on plain http to a remote host', 'Refused: https required'),
    "test_scan_with_no_urls_reports_nothing": ('US-29', 'AC1', 'leaktrace scan with an empty URL list', '0 URLs, 0 findings'),
    "test_every_evidence_type_maps_to_cbom_components": ("US-17", "AC1", "Receipt, tree head, cosignature and wrapped key against LeakTrace's own CBOM", "Each maps to the CBOM references of its algorithms"),
    "test_record_with_an_unmapped_algorithm_is_refused": ("US-17", "AC1", "Receipt whose signature or hash algorithm is missing from the CBOM", "Refused, naming the algorithm"),
    "test_only_records_on_the_at_risk_component_are_renewed": ("US-17", "AC1", "Two receipts, one on an at-risk algorithm; illustrative deadline", "Only that one is renewed; both verify after the deadline"),
    "test_missing_or_stray_deadlines_are_refused": ("US-17", "AC1", "Algorithm without a deadline; deadline for a component not in the CBOM", "Both refused"),
    "test_receipt_anchored_before_the_break_is_accepted": ("US-17", "AC2", "Receipt whose tree head two holders pinned before the break", "Accepted"),
    "test_post_break_resigned_record_without_an_earlier_anchor_is_refused": ("US-17", "AC2", "Backdated receipt and head made with the stolen keys, then re-signed with SLH-DSA", "Signatures verify, anchor check refuses it"),
    "test_rewritten_anchor_chain_does_not_match_the_pins": ("US-17", "AC2", "A new anchor chain that starts with the forged head", "Refused"),
    "test_one_holder_cannot_stand_in_for_two": ("US-17", "AC2", "One holder's pin given twice, two holders needed", "Refused"),
    "test_any_changed_link_in_the_anchor_is_refused": ("US-17", "AC2", "Receipt, head, position or pin changed; no pin required", "Refused"),
    "test_leaker_scores_above_the_committed_threshold_and_others_do_not": ("US-16", "AC2/AC3", "Synthetic codewords, copy equal to Alice's", "Alice guilty; Bob inconclusive"),
    "test_unreadable_copy_is_inconclusive": ("US-16", "AC2", "Copy with no readable symbol", "Inconclusive, score 0"),
    "test_parameters_tuned_after_the_leak_are_refused": ("US-16", "AC3", "Threshold, bias, coalition bound or salt changed after release", "Refused: does not match the commitment"),
    "test_parameters_committed_after_the_release_are_refused": ("US-16", "AC3", "Commitment logged after the receipt", "Refused"),
    "test_parameters_for_another_document_are_refused": ("US-16", "AC3", "Parameters of another document", "Refused"),
    "test_log_entry_hides_the_parameters": ("US-16", "AC3", "Log entry of a commitment", "Salted hash only; bias not visible"),
    "test_score_matches_the_symmetric_tardos_formula": ("US-16", "AC1", "One position, every symbol pair", "Integer score equals the formula"),
    "test_bad_accusation_input_is_refused": ("US-16", "AC3", "Bias of 0 or 1, empty code, zero threshold, short salt, wrong lengths or symbols", "Refused"),
    "test_console_page_is_served_with_a_strict_policy_and_no_data": ("US-13", "AC1", "Open / without a token", "Page with a strict content policy and no document data"),
    "test_whoami_and_lists_follow_the_token": ("US-13", "AC1", "Admin, SOC, person and wrong tokens", "Each sees its own side; lists are admin only"),
    "test_uploaded_receipt_is_checked_line_by_line": ("US-13", "AC2/AC3", "Receipt before and after cosigning; edited; malformed", "Each check named with its result; malformed refused"),
    "test_reported_copy_is_matched_logged_and_not_blamed_on_the_reporter": ("US-21", "AC1", "Bob reports a copy he saw; another text", "Match logged as an unattributed alert, content not stored; other text does not match"),
    "test_soc_case_notes_are_added_in_order_and_logged": ("US-28", "AC5", "Two notes on one alert", "Both kept in order, last status shown, log check passes"),
    "test_case_notes_need_a_real_alert_a_known_status_and_a_soc_token": ("US-28", "AC3/AC5", "Unknown status, entry that is not an alert, person and admin keys", "Refused"),
    "test_reports_and_case_notes_survive_a_restart": ("US-12", "AC1", "Report and case note, then reopen the database", "Status kept"),
    "test_start_keeps_its_keys_and_serves_only_this_machine": ("US-29", "AC5", "leaktrace start twice on one folder", "Same admin token and log; listens on 127.0.0.1 only"),
    "test_launcher_runs_the_other_entry_points": ("US-29", "AC5", "leaktrace ecdat on a small tree", "CBOM written"),
}


def main() -> int:
    subprocess.run([sys.executable, "-m", "pytest", "-q", f"--junitxml={XML}"], cwd=ROOT,
                   stdout=subprocess.DEVNULL)
    results: "OrderedDict[str, list[str]]" = OrderedDict()
    for tc in ET.parse(XML).getroot().iter("testcase"):
        base = re.sub(r"\[.*\]$", "", tc.get("name"))
        failed = any(c.tag in ("failure", "error") for c in tc)
        skipped = any(c.tag == "skipped" for c in tc)
        results.setdefault(base, []).append("FAIL" if failed else "SKIP" if skipped else "PASS")
    missing = [b for b in results if b not in CASES]
    if missing:
        print("unmapped tests:", missing)
        return 1
    order = sorted(results, key=lambda b: (CASES[b][0], list(CASES).index(b)))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    commit = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    total = sum(len(v) for v in results.values())
    passed = sum(v.count("PASS") for v in results.values())
    lines = [
        "# Functional test case document: Sprint 1",
        "",
        f"Generated by `scripts/review1_testcases.py` from a pytest run on {now} at commit `{commit}`.",
        f"Result: **{passed} of {total} test runs passed** ({len(results)} test cases; parametrised runs are grouped).",
        "Environment: laboratory (team machine / CI), synthetic data only. Each case comes from an acceptance",
        "criterion in `product_backlog.csv`. The Actual column is copied from the run, not typed.",
        "",
        "| TC | Story | AC | Input / steps | Expected | Actual | Runs | Test |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, b in enumerate(order, 1):
        story, ac, steps, expected = CASES[b]
        r = results[b]
        actual = "PASS" if all(x == "PASS" for x in r) else "FAIL" if "FAIL" in r else "SKIP"
        lines.append(f"| TC-{i:02d} | {story} | {ac} | {steps} | {expected} | **{actual}** | {len(r)} | `{b}` |")
    lines += ["", "## Can these tests fail?", "",
              "A test that cannot fail proves nothing, so bugs were planted on purpose and the suite re-run:",
              "",
              "| Module | Planted bugs | Caught |", "|---|---|---|",
              "| receipts.py | 5 (Sprint 1, 8 Dec) | 5 |",
              "| witness.py | 5 (Sprint 1, 13 Dec) | 5 |",
              "| gate.py | 6: each of the five checks skipped; quorum k forced to 1 | 6 |",
              "| ecdat | 6: comments kept, docstrings kept, RC4 rule dropped, precision formula wrong, signature over metadata only, wrong NIST level | 6 (the precision bug only after one test was added) |",
              ""]
    OUT.write_text("\n".join(lines), encoding="utf-8")
    print(f"{passed}/{total} passed -> {OUT}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    raise SystemExit(main())
