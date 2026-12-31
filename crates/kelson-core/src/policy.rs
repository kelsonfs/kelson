use crate::error::{KelsonError, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

/// Classifies workspace paths into versioned source files ("State") vs block-backed
/// scratch trees ("Scratch"), preventing sync overhead on large regenerable dependency/build directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubtreeClass {
    /// Source code, configs, docs, and artifacts — versioned in the workspace file tree.
    State,
    /// Regenerable dependency/build trees (`node_modules/`, `.venv/`, `target/`).
    ScratchBlock,
}

#[derive(Debug, Clone)]
pub struct SubtreePolicy {
    patterns: Vec<String>,
    globset: GlobSet,
}

impl Default for SubtreePolicy {
    fn default() -> Self {
        let patterns = vec![
            "node_modules".to_string(),
            "node_modules/**".to_string(),
            "**/node_modules".to_string(),
            "**/node_modules/**".to_string(),
            ".venv".to_string(),
            ".venv/**".to_string(),
            "**/.venv".to_string(),
            "**/.venv/**".to_string(),
            "target".to_string(),
            "target/**".to_string(),
            "**/target".to_string(),
            "**/target/**".to_string(),
            ".cache".to_string(),
            ".cache/**".to_string(),
            "**/.cache".to_string(),
            "**/.cache/**".to_string(),
            "__pycache__".to_string(),
            "__pycache__/**".to_string(),
            "**/__pycache__".to_string(),
            "**/__pycache__/**".to_string(),
        ];
        Self::from_patterns(patterns).expect("default subtree patterns must compile")
    }
}

impl SubtreePolicy {
    /// Returns a [`SubtreePolicy`] extending [`SubtreePolicy::default`] with common ML/GPU
    /// scratch directories (`checkpoints`, `wandb`, `.triton`, `models`, `outputs`) so large
    /// training artifacts and caches stay out of versioned CAS trees.
    pub fn ml_default() -> Self {
        let mut patterns = Self::default().patterns;
        for dir in ["checkpoints", "wandb", ".triton", "models", "outputs"] {
            patterns.push(dir.to_string());
            patterns.push(format!("{dir}/**"));
            patterns.push(format!("**/{dir}"));
            patterns.push(format!("**/{dir}/**"));
        }
        Self::from_patterns(patterns).expect("ml default subtree patterns must compile")
    }

    pub fn from_patterns(patterns: Vec<String>) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        for pat in &patterns {
            let glob = Glob::new(pat)
                .map_err(|e| KelsonError::InvalidArgument(format!("invalid glob {pat}: {e}")))?;
            builder.add(glob);
        }
        let globset = builder
            .build()
            .map_err(|e| KelsonError::InvalidArgument(format!("failed to compile globs: {e}")))?;
        Ok(Self { patterns, globset })
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub fn classify(&self, rel_path: &str) -> SubtreeClass {
        let mut normalized = rel_path;
        loop {
            let trimmed = normalized.trim_start_matches('/');
            if let Some(rest) = trimmed.strip_prefix("./") {
                normalized = rest;
                continue;
            }
            if trimmed == "." {
                normalized = "";
                break;
            }
            normalized = trimmed;
            break;
        }
        if self.globset.is_match(normalized) {
            SubtreeClass::ScratchBlock
        } else {
            SubtreeClass::State
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_state_and_scratch_paths() {
        let policy = SubtreePolicy::default();
        assert_eq!(policy.classify("plan.md"), SubtreeClass::State);
        assert_eq!(policy.classify("src/main.rs"), SubtreeClass::State);
        assert_eq!(
            policy.classify("node_modules/lodash/index.js"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("/./node_modules/lodash/index.js"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("././target/debug/kelson"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("///./.venv/lib/python3.12/site.py"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("apps/web/node_modules/react/index.js"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify(".venv/lib/python3.12/site.py"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("target/debug/kelson"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("checkpoints/step-100.pt"),
            SubtreeClass::State
        );
    }

    #[test]
    fn ml_default_extends_default_with_ml_scratch_dirs() {
        let policy = SubtreePolicy::ml_default();
        // Source files remain versioned State.
        assert_eq!(policy.classify("train.py"), SubtreeClass::State);
        assert_eq!(
            policy.classify("src/kernels/flash_attn.cu"),
            SubtreeClass::State
        );
        assert_eq!(policy.classify("configs/lora.yaml"), SubtreeClass::State);

        // Inherited defaults still match ScratchBlock.
        assert_eq!(
            policy.classify("node_modules/pkg/index.js"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify(".venv/bin/python"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("target/release/app"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify(".cache/pip/wheels/a.whl"),
            SubtreeClass::ScratchBlock
        );
        assert_eq!(
            policy.classify("src/__pycache__/train.cpython-312.pyc"),
            SubtreeClass::ScratchBlock
        );

        // ML scratch dirs match at root, bare dir, and nested subpaths.
        for dir in ["checkpoints", "wandb", ".triton", "models", "outputs"] {
            assert_eq!(
                policy.classify(dir),
                SubtreeClass::ScratchBlock,
                "bare dir {dir} should be ScratchBlock"
            );
            assert_eq!(
                policy.classify(&format!("{dir}/artifact.safetensors")),
                SubtreeClass::ScratchBlock,
                "root file under {dir} should be ScratchBlock"
            );
            assert_eq!(
                policy.classify(&format!("runs/exp1/{dir}")),
                SubtreeClass::ScratchBlock,
                "nested bare dir {dir} should be ScratchBlock"
            );
            assert_eq!(
                policy.classify(&format!("runs/exp1/{dir}/sub/step-500.pt")),
                SubtreeClass::ScratchBlock,
                "nested file under {dir} should be ScratchBlock"
            );
        }
    }
}
