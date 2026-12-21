//! Recursive binary split-pane layout tree for multi-pane terminal tabs.

use uuid::Uuid;

/// Orientation of a split divider between two child panes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SplitAxis {
    /// Side-by-side panes separated by a vertical divider (left | right).
    Vertical,
    /// Stacked panes separated by a horizontal divider (top / bottom).
    Horizontal,
}

/// Minimum and maximum fraction allowed for the first child of a split.
pub const MIN_SPLIT_RATIO: f32 = 0.15;
pub const MAX_SPLIT_RATIO: f32 = 0.85;

/// Binary layout tree storing terminal panes inside a single tab.
#[derive(Debug)]
pub enum PaneNode<T> {
    Leaf {
        id: Uuid,
        value: T,
    },
    Split {
        split_id: Uuid,
        axis: SplitAxis,
        ratio: f32,
        first: Box<PaneNode<T>>,
        second: Box<PaneNode<T>>,
    },
}

impl<T> PaneNode<T> {
    pub fn new_leaf(id: Uuid, value: T) -> Self {
        Self::Leaf { id, value }
    }

    /// Count total leaf panes in this tree.
    pub fn pane_count(&self) -> usize {
        match self {
            Self::Leaf { .. } => 1,
            Self::Split { first, second, .. } => first.pane_count() + second.pane_count(),
        }
    }

    /// Collect all leaf IDs in depth-first left-to-right / top-to-bottom order.
    pub fn leaf_ids(&self) -> Vec<Uuid> {
        let mut out = Vec::new();
        self.collect_leaf_ids(&mut out);
        out
    }

    fn collect_leaf_ids(&self, out: &mut Vec<Uuid>) {
        match self {
            Self::Leaf { id, .. } => out.push(*id),
            Self::Split { first, second, .. } => {
                first.collect_leaf_ids(out);
                second.collect_leaf_ids(out);
            }
        }
    }

    /// Find a leaf value by pane ID.
    pub fn find(&self, target_id: Uuid) -> Option<&T> {
        match self {
            Self::Leaf { id, value } if *id == target_id => Some(value),
            Self::Leaf { .. } => None,
            Self::Split { first, second, .. } => {
                first.find(target_id).or_else(|| second.find(target_id))
            }
        }
    }

    /// Return the first leaf ID in the tree.
    pub fn first_leaf_id(&self) -> Uuid {
        match self {
            Self::Leaf { id, .. } => *id,
            Self::Split { first, .. } => first.first_leaf_id(),
        }
    }

    /// Visit every leaf pane in order.
    pub fn for_each_leaf(&self, f: &mut impl FnMut(Uuid, &T)) {
        match self {
            Self::Leaf { id, value } => f(*id, value),
            Self::Split { first, second, .. } => {
                first.for_each_leaf(f);
                second.for_each_leaf(f);
            }
        }
    }

    /// Replace an existing leaf in-place (preserving its exact split position and ratio).
    pub fn replace_leaf(&mut self, old_id: Uuid, new_id: Uuid, new_value: T) -> bool {
        match self {
            Self::Leaf { id, value } if *id == old_id => {
                *id = new_id;
                *value = new_value;
                true
            }
            Self::Leaf { .. } => false,
            Self::Split { first, second, .. } => {
                if first.find(old_id).is_some() {
                    first.replace_leaf(old_id, new_id, new_value)
                } else {
                    second.replace_leaf(old_id, new_id, new_value)
                }
            }
        }
    }

    /// Return the next leaf ID after `current` (wrapping around).
    pub fn next_leaf_id(&self, current: Uuid) -> Option<Uuid> {
        let ids = self.leaf_ids();
        if ids.len() <= 1 {
            return ids.first().copied();
        }
        let pos = ids.iter().position(|&id| id == current).unwrap_or(0);
        Some(ids[(pos + 1) % ids.len()])
    }

    /// Return the previous leaf ID before `current` (wrapping around).
    pub fn prev_leaf_id(&self, current: Uuid) -> Option<Uuid> {
        let ids = self.leaf_ids();
        if ids.len() <= 1 {
            return ids.first().copied();
        }
        let pos = ids.iter().position(|&id| id == current).unwrap_or(0);
        let prev = if pos == 0 { ids.len() - 1 } else { pos - 1 };
        Some(ids[prev])
    }

    /// Split `target_id` along `axis`, placing the new pane as the second child at 50/50 ratio.
    pub fn split_pane(
        self,
        target_id: Uuid,
        axis: SplitAxis,
        new_id: Uuid,
        new_value: T,
    ) -> (Self, bool) {
        self.split_pane_inner(target_id, axis, new_id, Some(new_value))
    }

    fn split_pane_inner(
        self,
        target_id: Uuid,
        axis: SplitAxis,
        new_id: Uuid,
        mut new_value: Option<T>,
    ) -> (Self, bool) {
        match self {
            Self::Leaf { id, value } if id == target_id => {
                if let Some(val) = new_value.take() {
                    let split = Self::Split {
                        split_id: Uuid::new_v4(),
                        axis,
                        ratio: 0.5,
                        first: Box::new(Self::Leaf { id, value }),
                        second: Box::new(Self::Leaf {
                            id: new_id,
                            value: val,
                        }),
                    };
                    (split, true)
                } else {
                    (Self::Leaf { id, value }, false)
                }
            }
            Self::Leaf { id, value } => (Self::Leaf { id, value }, false),
            Self::Split {
                split_id,
                axis: node_axis,
                ratio,
                first,
                second,
            } => {
                if first.find(target_id).is_some() {
                    let (new_first, did_split) =
                        first.split_pane_inner(target_id, axis, new_id, new_value);
                    (
                        Self::Split {
                            split_id,
                            axis: node_axis,
                            ratio,
                            first: Box::new(new_first),
                            second,
                        },
                        did_split,
                    )
                } else {
                    let (new_second, did_split) =
                        second.split_pane_inner(target_id, axis, new_id, new_value);
                    (
                        Self::Split {
                            split_id,
                            axis: node_axis,
                            ratio,
                            first,
                            second: Box::new(new_second),
                        },
                        did_split,
                    )
                }
            }
        }
    }

    /// Remove `target_id` from the tree, collapsing its parent split into the surviving sibling.
    /// Returns `(remaining_tree, next_focus_pane_id)`.
    pub fn remove_pane(self, target_id: Uuid) -> (Option<Self>, Option<Uuid>) {
        match self {
            Self::Leaf { id, .. } if id == target_id => (None, None),
            Self::Leaf { id, value } => (Some(Self::Leaf { id, value }), None),
            Self::Split {
                split_id,
                axis,
                ratio,
                first,
                second,
            } => {
                if first.find(target_id).is_some() {
                    let (rem_first, next_focus) = first.remove_pane(target_id);
                    match rem_first {
                        None => {
                            let focus = second.first_leaf_id();
                            (Some(*second), Some(focus))
                        }
                        Some(f) => (
                            Some(Self::Split {
                                split_id,
                                axis,
                                ratio,
                                first: Box::new(f),
                                second,
                            }),
                            next_focus,
                        ),
                    }
                } else if second.find(target_id).is_some() {
                    let (rem_second, next_focus) = second.remove_pane(target_id);
                    match rem_second {
                        None => {
                            let focus = first.first_leaf_id();
                            (Some(*first), Some(focus))
                        }
                        Some(s) => (
                            Some(Self::Split {
                                split_id,
                                axis,
                                ratio,
                                first,
                                second: Box::new(s),
                            }),
                            next_focus,
                        ),
                    }
                } else {
                    (
                        Some(Self::Split {
                            split_id,
                            axis,
                            ratio,
                            first,
                            second,
                        }),
                        None,
                    )
                }
            }
        }
    }

    /// Update the split ratio for `target_split_id`, clamped to `[MIN_SPLIT_RATIO, MAX_SPLIT_RATIO]`.
    pub fn set_ratio(&mut self, target_split_id: Uuid, new_ratio: f32) -> bool {
        if !new_ratio.is_finite() {
            return false;
        }
        match self {
            Self::Leaf { .. } => false,
            Self::Split {
                split_id,
                ratio,
                first,
                second,
                ..
            } => {
                if *split_id == target_split_id {
                    *ratio = new_ratio.clamp(MIN_SPLIT_RATIO, MAX_SPLIT_RATIO);
                    true
                } else {
                    first.set_ratio(target_split_id, new_ratio)
                        || second.set_ratio(target_split_id, new_ratio)
                }
            }
        }
    }

    /// Reset every split ratio in this tree back to an even 50/50 split.
    pub fn equalize_ratios(&mut self) -> bool {
        match self {
            Self::Leaf { .. } => false,
            Self::Split {
                ratio,
                first,
                second,
                ..
            } => {
                let mut changed = (*ratio - 0.5).abs() > 1e-4;
                *ratio = 0.5;
                changed |= first.equalize_ratios();
                changed |= second.equalize_ratios();
                changed
            }
        }
    }

    /// Look up the current ratio of a split node.
    #[cfg(test)]
    pub fn split_ratio(&self, target_split_id: Uuid) -> Option<f32> {
        match self {
            Self::Leaf { .. } => None,
            Self::Split {
                split_id,
                ratio,
                first,
                second,
                ..
            } => {
                if *split_id == target_split_id {
                    Some(*ratio)
                } else {
                    first
                        .split_ratio(target_split_id)
                        .or_else(|| second.split_ratio(target_split_id))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_cycles_resizes_and_collapses_cleanly() {
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let p3 = Uuid::new_v4();

        let tree = PaneNode::new_leaf(p1, "pane-1");
        assert_eq!(tree.pane_count(), 1);

        let (tree, ok) = tree.split_pane(p1, SplitAxis::Vertical, p2, "pane-2");
        assert!(ok);
        assert_eq!(tree.pane_count(), 2);

        let (mut tree, ok) = tree.split_pane(p2, SplitAxis::Horizontal, p3, "pane-3");
        assert!(ok);
        assert_eq!(tree.pane_count(), 3);
        assert_eq!(tree.leaf_ids(), vec![p1, p2, p3]);
        assert_eq!(tree.next_leaf_id(p1), Some(p2));
        assert_eq!(tree.next_leaf_id(p3), Some(p1));
        assert_eq!(tree.prev_leaf_id(p1), Some(p3));

        // Resize root split and verify clamping.
        let root_split_id = match &tree {
            PaneNode::Split { split_id, .. } => *split_id,
            _ => unreachable!(),
        };
        assert!(tree.set_ratio(root_split_id, 0.99));
        assert!((tree.split_ratio(root_split_id).unwrap() - MAX_SPLIT_RATIO).abs() < 1e-6);
        assert!(tree.set_ratio(root_split_id, 0.01));
        assert!((tree.split_ratio(root_split_id).unwrap() - MIN_SPLIT_RATIO).abs() < 1e-6);
        // Non-finite ratios (NaN / Inf) must be rejected without corrupting tree layout.
        assert!(!tree.set_ratio(root_split_id, f32::NAN));
        assert!(!tree.set_ratio(root_split_id, f32::INFINITY));
        assert!((tree.split_ratio(root_split_id).unwrap() - MIN_SPLIT_RATIO).abs() < 1e-6);
        assert!(tree.equalize_ratios());
        assert!((tree.split_ratio(root_split_id).unwrap() - 0.5).abs() < 1e-6);
        assert!(!tree.equalize_ratios());

        // Remove middle pane p2 -> p3 survives and receives focus.
        let (tree, next_focus) = tree.remove_pane(p2);
        let tree = tree.unwrap();
        assert_eq!(next_focus, Some(p3));
        assert_eq!(tree.leaf_ids(), vec![p1, p3]);

        // Remove p3 -> collapses back to single leaf p1.
        let (tree, next_focus) = tree.remove_pane(p3);
        let tree = tree.unwrap();
        assert_eq!(next_focus, Some(p1));
        assert_eq!(tree.pane_count(), 1);

        // Remove final leaf -> None (tab should close).
        let (tree, _) = tree.remove_pane(p1);
        assert!(tree.is_none());
    }
}
