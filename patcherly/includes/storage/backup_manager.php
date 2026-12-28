<?php
/**
 * Pre-apply backup manager: versioned snapshots with checksums, compression, and verification.
 */

if (!defined('ABSPATH')) { exit; }

require_once __DIR__ . '/storage_paths.php';
require_once dirname(__DIR__, 2) . '/includes/boot/filesystem_helpers.php';

class Patcherly_BackupManager {
    private $backupRoot;

    /**
     * @param string|null $backupRoot Root for backups; falls back to PATCHERLY_BACKUP_ROOT env then
     *                                wp-content/uploads/patcherly/backups. Prefer a path outside webroot.
     */
    public function __construct($backupRoot = null) {
        patcherly_ensure_storage_tree();
        if ($backupRoot === null) {
            $this->backupRoot = patcherly_backup_root();
        } else {
            $this->backupRoot = realpath($backupRoot) ?: $backupRoot;
        }
        if (!is_dir($this->backupRoot)) {
            wp_mkdir_p($this->backupRoot);
            if (function_exists('WP_Filesystem')) {
                if (defined('ABSPATH') && file_exists(ABSPATH . 'wp-admin/includes/file.php')) {
                    require_once ABSPATH . 'wp-admin/includes/file.php';
                }
                if (function_exists('WP_Filesystem') && WP_Filesystem()) {
                    global $wp_filesystem;
                    if ($wp_filesystem) {
                        $wp_filesystem->chmod($this->backupRoot, 0700);
                    }
                }
            }
        }
        patcherly_ensure_directory_protection($this->backupRoot);
    }

    /**
     * Boundary-safe check that $candidatePath is under ABSPATH (works when the
     * leaf file does not exist yet - resolves parent + basename).
     */
    private function is_path_within_abspath($candidatePath) {
        $wp_root_real = realpath(ABSPATH);
        if ($wp_root_real === false) {
            return false;
        }
        $resolved = realpath($candidatePath);
        if ($resolved === false) {
            $base = basename((string) $candidatePath);
            if ($base === '' || $base === '.' || $base === '..') {
                return false;
            }
            $resolvedDir = realpath(dirname((string) $candidatePath));
            if ($resolvedDir === false) {
                return false;
            }
            $resolved = $resolvedDir . DIRECTORY_SEPARATOR . $base;
        }
        $sep = DIRECTORY_SEPARATOR;
        return ($resolved === $wp_root_real)
            || (strpos($resolved, rtrim($wp_root_real, $sep) . $sep) === 0);
    }

    /**
     * Managed hosts (WP Engine, etc.) often refuse creating executable web
     * extensions under wp-content/uploads. Backup leaves are opaque snapshots —
     * never keep a runnable extension on the leaf name.
     */
    private function disarm_backup_leaf_extension(string $name): string {
        $blocked = [
            'php', 'phtml', 'phar', 'php3', 'php4', 'php5', 'php7', 'php8',
            'cgi', 'pl', 'py', 'exe', 'shtml', 'htaccess',
        ];
        $lower = strtolower($name);
        foreach ($blocked as $ext) {
            $suffix = '.' . $ext;
            $len = strlen($suffix);
            if ($len > 0 && substr($lower, -$len) === $suffix) {
                return $name . '.bak';
            }
        }
        return $name;
    }

    /**
     * Unique backup leaf name: path relative to ABSPATH (when under the install)
     * with separators → `_`, then sanitize each path segment so sanitize_file_name
     * cannot collapse two different paths to the same basename. Executable
     * extensions are disarmed (e.g. `.php` → `.php.bak`).
     */
    private function unique_backup_file_name($filePath) {
        $normalized = str_replace('\\', '/', (string) $filePath);
        $normalized = preg_replace('#^[A-Za-z]:#', '', $normalized);
        if (defined('ABSPATH')) {
            $abs = rtrim(str_replace('\\', '/', (string) ABSPATH), '/');
            $abs = preg_replace('#^[A-Za-z]:#', '', $abs);
            if ($abs !== '' && strpos($normalized, $abs . '/') === 0) {
                $normalized = substr($normalized, strlen($abs));
            }
        }
        $normalized = ltrim($normalized, '/');
        $parts = explode('/', $normalized);
        $safe = [];
        foreach ($parts as $part) {
            if ($part === '' || $part === '.' || $part === '..') {
                continue;
            }
            $sanitized = sanitize_file_name($part);
            if ($sanitized !== '') {
                $safe[] = $sanitized;
            }
        }
        $name = implode('_', $safe);
        if ($name === '') {
            $name = sanitize_file_name(basename((string) $filePath));
        }
        return $this->disarm_backup_leaf_extension($name !== '' ? $name : 'backup.bin');
    }
    
    /**
     * Create a versioned backup with checksums.
     * 
     * @param string $errorId Unique error identifier
     * @param array $files List of file paths to backup
     * @param bool $compress Whether to compress backup files
     * @param bool $verify Whether to verify backup integrity after creation
     * @return array|WP_Error BackupMetadata array or WP_Error on failure
     */
    public function create_backup($errorId, $files, $compress = true, $verify = true) {
        // gmdate() to anchor the timestamp in UTC regardless of the site's
        // configured timezone -- backup dir names must be stable for
        // rollback lookups.
        $timestamp = gmdate('Y-m-d\TH-i-s\Z', time());
        $backupDir = $this->backupRoot . DIRECTORY_SEPARATOR . sanitize_file_name($errorId) . DIRECTORY_SEPARATOR . $timestamp;
        
        if (!wp_mkdir_p($backupDir)) {
            return new WP_Error('backup_create_failed', 'Failed to create backup directory: ' . $backupDir);
        }
        // Per-error and timestamp nested dirs under backups/ - protect each for Apache/IIS.
        if (function_exists('patcherly_ensure_directory_protection')) {
            patcherly_ensure_directory_protection(dirname($backupDir));
            patcherly_ensure_directory_protection($backupDir);
        }

        patcherly_debug_log("Creating backup in {$backupDir} for " . count($files) . " file(s)");
        
        $backupManifest = [];
        
        foreach ($files as $filePath) {
            // Listed path outside ABSPATH → abort (not silent skip)
            if (!$this->is_path_within_abspath($filePath)) {
                return new WP_Error(
                    'backup_path_outside_root',
                    'Refusing backup outside WordPress root: ' . $filePath
                );
            }

            // Missing files the patch will create - skip-OK
            if (!file_exists($filePath)) {
                patcherly_debug_log("File not found, skipping: {$filePath}");
                continue;
            }

            $real_file = realpath($filePath);
            if ($real_file === false || !is_file($real_file)) {
                patcherly_debug_log("File not found, skipping: {$filePath}");
                continue;
            }

            try {
                // Read file content
                $content = @file_get_contents($real_file);
                if ($content === false) {
                    return new WP_Error(
                        'backup_read_failed',
                        'Failed to read existing file for backup: ' . $real_file
                    );
                }
                
                // Calculate checksum
                $checksum = hash('sha256', $content);
                $fileSize = strlen($content);
                
                // Unique name (path segments → `_`), executable extensions disarmed
                $backupFileName = $this->unique_backup_file_name($real_file);
                $backupFile = $backupDir . DIRECTORY_SEPARATOR . $backupFileName;

                $finalBackupFile = $backupFile;
                $finalSize = $fileSize;
                $wasCompressed = false;

                // Prefer writing .gz directly when compressing so we never stage a
                // plain .php-like leaf under uploads/ (WP Engine blocks those).
                if ($compress && $fileSize > 0) {
                    $compressedFile = $backupFile . '.gz';
                    $compressed = @gzencode($content, 9);
                    if ($compressed === false) {
                        return new WP_Error(
                            'backup_compress_failed',
                            'Failed to compress backup file: ' . $backupFile
                        );
                    }
                    $wrote = function_exists('patcherly_write_file_contents')
                        ? patcherly_write_file_contents($compressedFile, $compressed)
                        : (@file_put_contents($compressedFile, $compressed) !== false);
                    if (!$wrote) {
                        return new WP_Error(
                            'backup_compress_failed',
                            'Failed to write compressed backup file: ' . $compressedFile
                        );
                    }
                    $finalBackupFile = $compressedFile;
                    $finalSize = strlen($compressed);
                    $wasCompressed = true;
                } else {
                    $wrote = function_exists('patcherly_write_file_contents')
                        ? patcherly_write_file_contents($backupFile, $content)
                        : (@file_put_contents($backupFile, $content) !== false);
                    if (!$wrote) {
                        return new WP_Error(
                            'backup_write_failed',
                            'Failed to write backup file: ' . $backupFile
                        );
                    }
                }
                
                $backupManifest[$filePath] = [
                    'checksum' => $checksum,
                    'size' => $finalSize,
                    'backup_path' => $finalBackupFile,
                    'original_size' => $fileSize,
                    'compressed' => $wasCompressed
                ];
                
                patcherly_debug_log("Backed up {$filePath} -> {$finalBackupFile} (checksum: " . substr($checksum, 0, 16) . "...)");
                
            } catch (Exception $e) {
                patcherly_debug_log("Failed to backup file {$filePath}: " . $e->getMessage());
                return new WP_Error(
                    'backup_file_failed',
                    'Failed to backup existing file ' . $filePath . ': ' . $e->getMessage()
                );
            }
        }
        
        if (empty($backupManifest)) {
            return new WP_Error('no_files_backed_up', 'No files were successfully backed up');
        }
        
        // Write manifest
        $manifestPath = $backupDir . DIRECTORY_SEPARATOR . 'manifest.json';
        $manifestData = [
            'error_id' => $errorId,
            'created_at' => $timestamp,
            'files' => $backupManifest,
            'backup_version' => 1
        ];
        if (@file_put_contents($manifestPath, json_encode($manifestData, JSON_PRETTY_PRINT)) === false) {
            return new WP_Error('manifest_write_failed', 'Failed to write manifest file');
        }
        
        // Verify backup integrity if requested
        $verified = true;
        if ($verify) {
            $verified = $this->verify_backup_integrity($backupDir, $backupManifest);
        }
        
        $metadata = [
            'error_id' => $errorId,
            'backup_dir' => $backupDir,
            'files' => array_keys($backupManifest),
            'manifest' => $backupManifest,
            'created_at' => $timestamp,
            'verified' => $verified
        ];
        
        patcherly_debug_log("Backup created successfully: {$backupDir} (verified: " . ($verified ? 'true' : 'false') . ")");
        return $metadata;
    }
    
    /** Verify backup integrity by recomputing SHA-256 checksums against the manifest. */
    private function verify_backup_integrity($backupDir, $manifest) {
        patcherly_debug_log("Verifying backup integrity in {$backupDir}");
        
        try {
            foreach ($manifest as $filePath => $fileInfo) {
                $backupFilePath = $fileInfo['backup_path'];
                $expectedChecksum = $fileInfo['checksum'];
                
                if (!file_exists($backupFilePath)) {
                    patcherly_debug_log("Backup file not found: {$backupFilePath}");
                    return false;
                }
                
                // Read and decompress if needed
                if ($fileInfo['compressed']) {
                    $compressed = @file_get_contents($backupFilePath);
                    if ($compressed === false) {
                        patcherly_debug_log("Failed to read compressed backup: {$backupFilePath}");
                        return false;
                    }
                    $content = @gzdecode($compressed);
                    if ($content === false) {
                        patcherly_debug_log("Failed to decompress backup: {$backupFilePath}");
                        return false;
                    }
                } else {
                    $content = @file_get_contents($backupFilePath);
                    if ($content === false) {
                        patcherly_debug_log("Failed to read backup: {$backupFilePath}");
                        return false;
                    }
                }
                
                // Verify checksum
                $actualChecksum = hash('sha256', $content);
                
                if ($actualChecksum !== $expectedChecksum) {
                    patcherly_debug_log(
                        "Checksum mismatch for {$filePath}: " .
                        "expected " . substr($expectedChecksum, 0, 16) . "..., " .
                        "got " . substr($actualChecksum, 0, 16) . "..."
                    );
                    return false;
                }
                
                patcherly_debug_log("Verified {$filePath} (checksum: " . substr($expectedChecksum, 0, 16) . "...)");
            }
            
            patcherly_debug_log('Backup integrity verification passed');
            return true;
            
        } catch (Exception $e) {
            patcherly_debug_log('Backup integrity verification failed: ' . $e->getMessage());
            return false;
        }
    }
    
    /**
     * Restore files from a backup. $targetFiles optionally remaps original paths to alternate targets.
     *
     * @return bool|WP_Error
     */
    public function restore_backup($backupDir, $targetFiles = null) {
        if (!is_dir($backupDir)) {
            return new WP_Error('backup_dir_not_found', "Backup directory not found: {$backupDir}");
        }
        
        $manifestPath = $backupDir . DIRECTORY_SEPARATOR . 'manifest.json';
        if (!file_exists($manifestPath)) {
            return new WP_Error('manifest_not_found', "Manifest not found in backup: {$manifestPath}");
        }
        
        try {
            // Load manifest
            $manifestContent = @file_get_contents($manifestPath);
            if ($manifestContent === false) {
                return new WP_Error('manifest_read_failed', 'Failed to read manifest file');
            }
            
            $manifestData = json_decode($manifestContent, true);
            if (!is_array($manifestData) || !isset($manifestData['files'])) {
                return new WP_Error('invalid_manifest', 'Invalid manifest format');
            }
            
            $files = $manifestData['files'];
            
            patcherly_debug_log("Restoring backup from {$backupDir}");
            
            $wp_root = ABSPATH;
            
            $failed = [];
            // Restore each file
            foreach ($files as $originalPath => $fileInfo) {
                $backupFilePath = $fileInfo['backup_path'];
                
                // Determine target file path
                if ($targetFiles && isset($targetFiles[$originalPath])) {
                    $targetPath = $targetFiles[$originalPath];
                } else {
                    $targetPath = $originalPath;
                }
                
                // Ensure target is within WordPress root for security (boundary-safe).
                $real_target = realpath(dirname($targetPath));
                $wp_root_real = realpath($wp_root);
                $inside = false;
                if ($real_target !== false && $wp_root_real !== false) {
                    $sep = DIRECTORY_SEPARATOR;
                    $inside = ($real_target === $wp_root_real)
                        || (strpos($real_target . $sep, $wp_root_real . $sep) === 0);
                }
                if (!$inside) {
                    patcherly_debug_log("Target path not within WordPress root, skipping: {$targetPath}");
                    $failed[] = $targetPath;
                    continue;
                }
                
                // Ensure target directory exists
                $targetDir = dirname($targetPath);
                if (!wp_mkdir_p($targetDir)) {
                    patcherly_debug_log("Failed to create target directory: {$targetDir}");
                    $failed[] = $targetPath;
                    continue;
                }
                
                // Read and decompress if needed
                if ($fileInfo['compressed']) {
                    $compressed = @file_get_contents($backupFilePath);
                    if ($compressed === false) {
                        patcherly_debug_log("Failed to read compressed backup: {$backupFilePath}");
                        $failed[] = $targetPath;
                        continue;
                    }
                    $content = @gzdecode($compressed);
                    if ($content === false) {
                        patcherly_debug_log("Failed to decompress backup: {$backupFilePath}");
                        $failed[] = $targetPath;
                        continue;
                    }
                } else {
                    $content = @file_get_contents($backupFilePath);
                    if ($content === false) {
                        patcherly_debug_log("Failed to read backup: {$backupFilePath}");
                        $failed[] = $targetPath;
                        continue;
                    }
                }
                
                // Write restored file
                if (!patcherly_write_file_contents($targetPath, $content)) {
                    patcherly_debug_log("Failed to write restored file: {$targetPath}");
                    $failed[] = $targetPath;
                    continue;
                }
                
                // Verify restored file checksum
                $restoredChecksum = hash('sha256', $content);
                $expectedChecksum = $fileInfo['checksum'];
                
                if ($restoredChecksum !== $expectedChecksum) {
                    patcherly_debug_log(
                        "Restored file checksum mismatch for {$originalPath}: " .
                        "expected " . substr($expectedChecksum, 0, 16) . "..., " .
                        "got " . substr($restoredChecksum, 0, 16) . "..."
                    );
                    return new WP_Error('checksum_mismatch', "Checksum mismatch for {$originalPath}");
                }
                
                patcherly_debug_log("Restored {$originalPath} -> {$targetPath}");
            }
            
            if ($failed !== []) {
                return new WP_Error('restore_incomplete', 'Could not restore: ' . implode(', ', $failed));
            }

            patcherly_debug_log('Backup restore completed successfully');
            return true;
            
        } catch (Exception $e) {
            return new WP_Error('restore_failed', 'Backup restore failed: ' . $e->getMessage());
        }
    }
    
    /** List available backups, optionally filtered by error_id. */
    public function list_backups($errorId = null) {
        $backups = [];
        
        if (!is_dir($this->backupRoot)) {
            return $backups;
        }
        
        $errorDirs = [];
        if ($errorId) {
            $errorDir = $this->backupRoot . DIRECTORY_SEPARATOR . sanitize_file_name($errorId);
            if (is_dir($errorDir)) {
                $errorDirs[] = $errorDir;
            } else {
                return $backups;
            }
        } else {
            $entries = @scandir($this->backupRoot);
            if ($entries === false) {
                return $backups;
            }
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..') continue;
                $entryPath = $this->backupRoot . DIRECTORY_SEPARATOR . $entry;
                if (is_dir($entryPath)) {
                    $errorDirs[] = $entryPath;
                }
            }
        }
        
        foreach ($errorDirs as $errorDir) {
            $entries = @scandir($errorDir);
            if ($entries === false) continue;
            
            foreach ($entries as $entry) {
                if ($entry === '.' || $entry === '..') continue;
                $backupDir = $errorDir . DIRECTORY_SEPARATOR . $entry;
                if (is_dir($backupDir)) {
                    $manifestPath = $backupDir . DIRECTORY_SEPARATOR . 'manifest.json';
                    if (file_exists($manifestPath)) {
                        try {
                            $manifestContent = @file_get_contents($manifestPath);
                            if ($manifestContent !== false) {
                                $manifestData = json_decode($manifestContent, true);
                                if (is_array($manifestData)) {
                                    $backups[] = [
                                        'error_id' => $manifestData['error_id'] ?? null,
                                        'backup_dir' => $backupDir,
                                        'created_at' => $manifestData['created_at'] ?? null,
                                        'files_count' => count($manifestData['files'] ?? [])
                                    ];
                                }
                            }
                        } catch (Exception $e) {
                            patcherly_debug_log("Failed to read manifest from {$manifestPath}: " . $e->getMessage());
                        }
                    }
                }
            }
        }
        
        return $backups;
    }
    
    /** The newest backup made for this error (backup_dir and files), or null. */
    public function latest_backup($errorId) {
        $backups = $errorId ? $this->list_backups($errorId) : [];
        if ($backups === []) {
            return null;
        }
        usort($backups, static fn($a, $b) => strcmp((string) $a['created_at'], (string) $b['created_at']));
        $newest = end($backups);
        $manifest = json_decode((string) file_get_contents($newest['backup_dir'] . DIRECTORY_SEPARATOR . 'manifest.json'), true);
        return $newest + ['files' => array_keys($manifest['files'] ?? [])];
    }

    // No cleanup helper here: connector pre-apply backups are intentionally customer-managed with
    // indefinite retention. Patcherly's own DB backups are a separate, server-side workflow.

    /**
     * Total bytes used by pre-apply backup trees under the backup root.
     * Ignores directory protection stubs (.htaccess, index.php, web.config).
     */
    public function get_backup_storage_bytes(): int {
        return $this->directory_bytes($this->backupRoot, true);
    }

    /**
     * Human-readable size for admin UI.
     */
    public function format_backup_storage_size(): string {
        return $this->format_bytes($this->get_backup_storage_bytes());
    }

    /**
     * Delete all pre-apply backup snapshots. Does not remove the empty backup root or unified storage.
     *
     * @return array{ok:bool,bytes_freed:int,sets_removed:int}
     */
    public function purge_all_backups(): array {
        $bytes_before = $this->get_backup_storage_bytes();
        $sets_removed = 0;
        if (!is_dir($this->backupRoot)) {
            return ['ok' => true, 'bytes_freed' => 0, 'sets_removed' => 0];
        }
        $entries = @scandir($this->backupRoot);
        if (!is_array($entries)) {
            return ['ok' => false, 'bytes_freed' => 0, 'sets_removed' => 0];
        }
        foreach ($entries as $entry) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $child = $this->backupRoot . DIRECTORY_SEPARATOR . $entry;
            if (!is_dir($child)) {
                if (function_exists('patcherly_is_safe_patcherly_storage_path')
                    && patcherly_is_safe_patcherly_storage_path($child)
                    && function_exists('wp_delete_file')) {
                    wp_delete_file($child);
                }
                continue;
            }
            if (!function_exists('patcherly_is_safe_patcherly_storage_path')
                || !patcherly_is_safe_patcherly_storage_path($child)) {
                continue;
            }
            if (patcherly_remove_directory_recursive($child)) {
                $sets_removed++;
            }
        }
        patcherly_ensure_directory_protection($this->backupRoot);
        $bytes_after = $this->get_backup_storage_bytes();
        return [
            'ok' => true,
            'bytes_freed' => max(0, $bytes_before - $bytes_after),
            'sets_removed' => $sets_removed,
        ];
    }

    private function directory_bytes(string $dir, bool $skip_protection_stubs = false): int {
        if (!is_dir($dir)) {
            return 0;
        }
        $total = 0;
        $items = @scandir($dir);
        if (!is_array($items)) {
            return 0;
        }
        foreach ($items as $item) {
            if ($item === '.' || $item === '..') {
                continue;
            }
            $path = $dir . DIRECTORY_SEPARATOR . $item;
            if (is_file($path)) {
                if ($skip_protection_stubs && in_array($item, ['.htaccess', 'index.php', 'index.html', 'web.config'], true)) {
                    continue;
                }
                $total += (int) @filesize($path);
            } elseif (is_dir($path)) {
                $total += $this->directory_bytes($path, $skip_protection_stubs);
            }
        }
        return $total;
    }

    private function format_bytes(int $bytes): string {
        if ($bytes < 1024) {
            return $bytes . ' B';
        }
        if ($bytes < 1048576) {
            return round($bytes / 1024, 1) . ' KB';
        }
        if ($bytes < 1073741824) {
            return round($bytes / 1048576, 1) . ' MB';
        }
        return round($bytes / 1073741824, 2) . ' GB';
    }

    // camelCase aliases for cross-connector API parity.
    public function createBackup($errorId, $files, $compress = true, $verify = true) {
        return $this->create_backup($errorId, $files, $compress, $verify);
    }

    public function restoreBackup($backupDir, $targetFiles = null) {
        return $this->restore_backup($backupDir, $targetFiles);
    }

    public function listBackups($errorId = null) {
        return $this->list_backups($errorId);
    }
}

