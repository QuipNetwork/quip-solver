//! Deterministic mempool assignment. Every coordinator ranks the same
//! solvers for an order, so they agree without talking to each other.

use sp_crypto_hashing::blake2_256;

/// How many solvers may take one order.
pub(crate) const ASSIGNEES_PER_ORDER: usize = 3;

/// Domain that separates this ranking from every other `BLAKE2b` use.
pub(crate) const ASSIGN_DOMAIN: &[u8] = b"quip/mempool-assign/v1";

/// The solvers assigned to `order_id`, in rank order.
///
/// Copies `solvers`, sorts that copy, and drops duplicates. The result is the
/// first `k` steps of a Fisher-Yates shuffle, where `k` is
/// [`ASSIGNEES_PER_ORDER`] or the number of distinct solvers, whichever is
/// smaller. With 3 or fewer solvers, every solver is assigned every order.
#[must_use]
pub(crate) fn assignees(order_id: u64, solvers: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut solvers = solvers.to_vec();
    solvers.sort_unstable();
    solvers.dedup();
    let n = solvers.len();
    let k = ASSIGNEES_PER_ORDER.min(n);
    for i in 0..k {
        let Ok(step) = u32::try_from(i) else {
            break;
        };
        let mut payload = Vec::with_capacity(ASSIGN_DOMAIN.len().saturating_add(12));
        payload.extend_from_slice(ASSIGN_DOMAIN);
        payload.extend_from_slice(&order_id.to_le_bytes());
        payload.extend_from_slice(&step.to_le_bytes());
        let hash = blake2_256(&payload);
        let head = hash.first_chunk::<8>().copied().unwrap_or([0; 8]);
        let draw = u64::from_le_bytes(head);
        let Ok(span) = u64::try_from(n.saturating_sub(i)) else {
            break;
        };
        if span == 0 {
            break;
        }
        let Ok(offset) = usize::try_from(draw % span) else {
            break;
        };
        let j = i.saturating_add(offset);
        if j < solvers.len() {
            solvers.swap(i, j);
        }
    }
    solvers.truncate(k);
    solvers
}

/// Position of `me` in [`assignees`], or `None` when this solver is not assigned.
#[must_use]
pub(crate) fn assignment_rank(order_id: u64, me: &[u8; 32], solvers: &[[u8; 32]]) -> Option<usize> {
    assignees(order_id, solvers)
        .iter()
        .position(|account| account == me)
}

#[cfg(test)]
mod tests {
    use super::{assignees, assignment_rank};

    /// Output of the task brief's Python script for 5 solvers `[0; 32]`
    /// through `[4; 32]` and order id 7. The script is `hashlib.blake2b`
    /// over `quip/mempool-assign/v1`, the little-endian order id, and the
    /// little-endian step, with `digest_size=32`.
    const GOLDEN_7: [u8; 3] = [2, 0, 4];

    #[test]
    fn three_or_fewer_solvers_are_all_assigned() {
        let s = [[1u8; 32], [2u8; 32]];
        let mut got = assignees(42, &s);
        got.sort_unstable();
        assert_eq!(got, s.to_vec());
    }

    #[test]
    fn an_order_gets_three_distinct_assignees() {
        let s: Vec<[u8; 32]> = (0..10u8).map(|b| [b; 32]).collect();
        for id in 0..1_000u64 {
            let a = assignees(id, &s);
            assert_eq!(a.len(), 3);
            let mut unique = a.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), 3, "order {id} assignees repeat: {a:?}");
        }
    }

    #[test]
    fn the_input_order_of_the_solver_list_does_not_matter() {
        let s: Vec<[u8; 32]> = (0..10u8).map(|b| [b; 32]).collect();
        let mut reversed = s.clone();
        reversed.reverse();
        for id in 0..100u64 {
            assert_eq!(assignees(id, &s), assignees(id, &reversed));
        }
    }

    #[test]
    fn assignments_spread_evenly_across_solvers() {
        // 10 solvers, 10_000 orders: each solver is assigned 3_000 times in
        // expectation. Allow +/- 10 %.
        let s: Vec<[u8; 32]> = (0..10u8).map(|b| [b; 32]).collect();
        let mut count = [0usize; 10];
        for id in 0..10_000u64 {
            for assignee in assignees(id, &s) {
                let Some(slot) = assignee
                    .first()
                    .copied()
                    .and_then(|byte| count.get_mut(usize::from(byte)))
                else {
                    panic!("solver byte is outside 0..10: {assignee:?}");
                };
                *slot += 1;
            }
        }
        assert!(
            count.iter().all(|&c| (2_700..=3_300).contains(&c)),
            "{count:?}"
        );
    }

    #[test]
    fn the_rule_matches_its_golden_vector() {
        // 5 solvers [0; 32] .. [4; 32], order id 7.
        let s: Vec<[u8; 32]> = (0..5u8).map(|b| [b; 32]).collect();
        let got: Vec<u8> = assignees(7, &s)
            .iter()
            .filter_map(|assignee| assignee.first().copied())
            .collect();
        assert_eq!(got, GOLDEN_7);
    }

    #[test]
    fn assignment_rank_is_the_position_in_assignees() {
        let s: Vec<[u8; 32]> = (0..5u8).map(|b| [b; 32]).collect();
        let assigned = assignees(7, &s);
        for (rank, account) in assigned.iter().enumerate() {
            assert_eq!(assignment_rank(7, account, &s), Some(rank));
        }
        let outsider = [9u8; 32];
        assert_eq!(assignment_rank(7, &outsider, &s), None);
    }
}
