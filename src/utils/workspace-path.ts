import * as fs from "node:fs/promises";
import * as path from "node:path";

/**
 * Error thrown when a filesystem path escapes or violates the allowed workspace root.
 */
export class WorkspacePathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "WorkspacePathError";
  }
}

/**
 * Resolves the configured workspace root directory.
 * Uses explicit rootDir if supplied, otherwise WEB_SEC_AUDITOR_WORKSPACE, otherwise process.cwd().
 */
export function getWorkspaceRoot(rootDir?: string): string {
  const configured = rootDir?.trim() || process.env.WEB_SEC_AUDITOR_WORKSPACE?.trim();
  return path.resolve(configured || process.cwd());
}

/**
 * Checks whether canonicalTarget is equal to or nested inside canonicalRoot.
 * Handles Windows case-insensitivity and cross-drive paths safely.
 */
export function isPathWithinRoot(canonicalRoot: string, canonicalTarget: string): boolean {
  const normRoot = process.platform === "win32" ? canonicalRoot.toLowerCase() : canonicalRoot;
  const normTarget = process.platform === "win32" ? canonicalTarget.toLowerCase() : canonicalTarget;

  const relative = path.relative(normRoot, normTarget);
  if (relative === "") {
    return true;
  }
  if (relative === ".." || relative.startsWith(`..${path.sep}`)) {
    return false;
  }
  if (path.isAbsolute(relative)) {
    return false;
  }
  return true;
}

/**
 * Resolves targetPath against the canonical workspace root and enforces strict confinement.
 * Rejects relative traversal (..), arbitrary absolute paths outside rootDir, null bytes,
 * and symlinks/junctions whose targets resolve outside the workspace root.
 */
export async function resolveWorkspacePath(targetPath: string, rootDir?: string): Promise<string> {
  if (typeof targetPath !== "string" || targetPath.trim() === "" || targetPath.includes("\0")) {
    throw new WorkspacePathError("Invalid path: path must be a non-empty string without null bytes.");
  }

  const rawRoot = getWorkspaceRoot(rootDir);
  let canonicalRoot: string;
  try {
    canonicalRoot = await fs.realpath(rawRoot);
  } catch (err) {
    throw new WorkspacePathError(
      `Invalid workspace root '${rawRoot}': ${(err as Error).message}`,
    );
  }

  // Resolve relative paths against canonicalRoot (not arbitrary process.cwd if custom root is set)
  const lexicalCandidate = path.resolve(canonicalRoot, targetPath);

  // Fail closed on lexical traversal or out-of-root absolute paths before touching disk targets
  if (!isPathWithinRoot(canonicalRoot, lexicalCandidate)) {
    throw new WorkspacePathError(
      `Path traversal restriction: '${targetPath}' resolves outside the allowed workspace root.`,
    );
  }

  try {
    const canonicalTarget = await fs.realpath(lexicalCandidate);
    if (!isPathWithinRoot(canonicalRoot, canonicalTarget)) {
      throw new WorkspacePathError(
        `Path traversal restriction: '${targetPath}' resolves via symlink outside the allowed workspace root.`,
      );
    }
    return canonicalTarget;
  } catch (err) {
    if (err instanceof WorkspacePathError) {
      throw err;
    }

    const code = (err as NodeJS.ErrnoException).code;
    if (code !== "ENOENT" && code !== "ENOTDIR") {
      throw new WorkspacePathError(
        `Unable to resolve workspace path '${targetPath}': ${(err as Error).message}`,
      );
    }

    // Reject dangling symlinks inside the workspace outright
    try {
      const lstat = await fs.lstat(lexicalCandidate);
      if (lstat.isSymbolicLink()) {
        throw new WorkspacePathError(
          `Path traversal restriction: '${targetPath}' is a dangling symlink and cannot be resolved safely within the workspace.`,
        );
      }
    } catch (lstatErr) {
      if (lstatErr instanceof WorkspacePathError) {
        throw lstatErr;
      }
    }

    // Walk up to the nearest existing ancestor inside the workspace to ensure no parent is an escaping symlink
    let probe = path.dirname(lexicalCandidate);
    const trailingSegments: string[] = [path.basename(lexicalCandidate)];

    while (true) {
      try {
        const realAncestor = await fs.realpath(probe);
        if (!isPathWithinRoot(canonicalRoot, realAncestor)) {
          throw new WorkspacePathError(
            `Path traversal restriction: '${targetPath}' traverses a symlink outside the allowed workspace root.`,
          );
        }
        const reconstructed = path.join(realAncestor, ...trailingSegments);
        if (!isPathWithinRoot(canonicalRoot, reconstructed)) {
          throw new WorkspacePathError(
            `Path traversal restriction: '${targetPath}' resolves outside the allowed workspace root.`,
          );
        }
        return reconstructed;
      } catch (ancestorErr) {
        if (ancestorErr instanceof WorkspacePathError) {
          throw ancestorErr;
        }
        const parent = path.dirname(probe);
        if (parent === probe || !isPathWithinRoot(canonicalRoot, parent)) {
          throw new WorkspacePathError(
            `Path traversal restriction: '${targetPath}' could not be confined within the workspace root.`,
          );
        }
        trailingSegments.unshift(path.basename(probe));
        probe = parent;
      }
    }
  }
}
