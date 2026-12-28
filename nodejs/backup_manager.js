/**
 * Agent-Side Backup Manager (Node.js)
 * Manages versioned backups with checksums, compression, and integrity verification.
 */

const fs = require('fs').promises;
const fsSync = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { promisify } = require('util');

const gzip = promisify(zlib.gzip);
const gunzip = promisify(zlib.gunzip);

class AgentBackupManager {
    /**
     * Initialize backup manager.
     * 
     * @param {string|null} backupRoot - Root directory for backups. If null, uses:
     *   - PATCHERLY_BACKUP_ROOT environment variable
     *   - .patcherly_backups/ under cwd (same default as the agent + uninstall wipe)
     */
    constructor(backupRoot = null) {
        if (backupRoot === null) {
            backupRoot = process.env.PATCHERLY_BACKUP_ROOT || '.patcherly_backups';
        }
        this.backupRoot = path.resolve(backupRoot);
        const configuredRoots = process.env.PATCHERLY_TARGET_ROOTS || '';
        const envRoots = configuredRoots
            .split(path.delimiter)
            .map((p) => p && p.trim())
            .filter(Boolean)
            .map((p) => path.resolve(p));
        this.allowedTargetRoots = Array.from(new Set([path.resolve(process.cwd()), ...envRoots]));
        this._ensureDir(this.backupRoot);
        this._ensureBackupProtection();
        const norm = this.backupRoot.replace(/\\/g, '/').toLowerCase();
        if (/(^|\/)(public|www|htdocs|httpdocs)(\/|$)/.test(norm)) {
            console.warn(
                'Patcherly: backup root looks webroot-relative (' + this.backupRoot +
                '). Prefer PATCHERLY_BACKUP_ROOT outside the document root.'
            );
        }
    }

    _isPathWithinAllowedRoots(candidatePath) {
        try {
            const resolved = path.resolve(candidatePath);
            return this.allowedTargetRoots.some((root) => {
                if (resolved === root) return true;
                return resolved.startsWith(root + path.sep);
            });
        } catch {
            return false;
        }
    }

    _sanitizeErrorId(errorId) {
        const safe = String(errorId || '').replace(/[^a-zA-Z0-9_-]/g, '');
        if (!safe) {
            throw new Error('invalid errorId');
        }
        return safe;
    }

    _isPathWithinBackupRoot(candidatePath) {
        try {
            const resolved = path.resolve(candidatePath);
            const root = path.resolve(this.backupRoot);
            if (resolved === root) return true;
            return resolved.startsWith(root + path.sep);
        } catch {
            return false;
        }
    }

    /**
     * Unique backup leaf name: path relative to filesystem root/anchor with
     * separators replaced by `_` (Python backup_manager parity). Avoids
     * same-basename collisions across directories.
     */
    _uniqueBackupFileName(filePath) {
        const resolved = path.resolve(filePath);
        const root = path.parse(resolved).root || '';
        let rel = resolved;
        if (root && resolved.length >= root.length
            && resolved.slice(0, root.length).toLowerCase() === root.toLowerCase()) {
            rel = resolved.slice(root.length);
        }
        const name = rel.split(/[/\\]+/).filter(Boolean).join('_');
        return name || path.basename(resolved);
    }

    /**
     * Ensure directory exists (synchronous for constructor)
     */
    _ensureDir(dirPath) {
        try {
            if (!fsSync.existsSync(dirPath)) {
                fsSync.mkdirSync(dirPath, { recursive: true, mode: 0o700 });  // Restrictive permissions
            }
        } catch (err) {
            console.error("Failed to create backup directory:", dirPath, err);
        }
    }

    /**
     * Ensure backup directory is protected from direct web access.
     */
    _ensureBackupProtection() {
        const htaccessFile = path.join(this.backupRoot, '.htaccess');
        
        // Create .htaccess if it doesn't exist
        if (!fsSync.existsSync(htaccessFile)) {
            try {
                const htaccessContent = 
                    "# Deny all direct access to backup files\n" +
                    "Order Deny,Allow\n" +
                    "Deny from all\n" +
                    "\n# Prevent directory listing\n" +
                    "Options -Indexes\n";
                fsSync.writeFileSync(htaccessFile, htaccessContent, 'utf8');
            } catch (err) {
                // May not have write permissions or not Apache
                console.warn("Failed to create .htaccess file:", err.message);
            }
        }

        // IIS deny (parity with WordPress storage_paths / PHP CLI backup manager)
        const webConfigFile = path.join(this.backupRoot, 'web.config');
        if (!fsSync.existsSync(webConfigFile)) {
            try {
                const webConfig =
                    '<?xml version="1.0" encoding="UTF-8"?>\n' +
                    '<configuration>\n' +
                    '  <system.webServer>\n' +
                    '    <authorization>\n' +
                    '      <deny users="*" />\n' +
                    '    </authorization>\n' +
                    '  </system.webServer>\n' +
                    '</configuration>\n';
                fsSync.writeFileSync(webConfigFile, webConfig, 'utf8');
            } catch (err) {
                console.warn("Failed to create web.config file:", err.message);
            }
        }
        
        // Create .nginx for Nginx (if using Nginx)
        const nginxFile = path.join(this.backupRoot, '.nginx');
        if (!fsSync.existsSync(nginxFile)) {
            try {
                const nginxContent = 
                    "# Nginx configuration snippet\n" +
                    "# Add to your Nginx server block:\n" +
                    "# location ~ ^/(.+\\.patcherly_backups)/ {\n" +
                    "#     deny all;\n" +
                    "#     return 403;\n" +
                    "# }\n";
                fsSync.writeFileSync(nginxFile, nginxContent, 'utf8');
            } catch (err) {
                console.warn("Failed to create .nginx file:", err.message);
            }
        }
        
        // Also create index.html to prevent directory listing
        const indexFile = path.join(this.backupRoot, 'index.html');
        if (!fsSync.existsSync(indexFile)) {
            try {
                fsSync.writeFileSync(indexFile, "<!-- Silence is golden. -->\n", 'utf8');
            } catch (err) {
                console.warn("Failed to create index.html file:", err.message);
            }
        }
    }

    /**
     * Create a versioned backup with checksums.
     * 
     * @param {string} errorId - Unique error identifier
     * @param {string[]} files - List of file paths to backup
     * @param {boolean} compress - Whether to compress backup files
     * @param {boolean} verify - Whether to verify backup integrity after creation
     * @returns {Promise<Object>} BackupMetadata object
     */
    async createBackup(errorId, files, compress = true, verify = true) {
        const safeErrorId = this._sanitizeErrorId(errorId);
        const timestamp = new Date().toISOString().replace(/:/g, '-');
        const backupDir = path.join(this.backupRoot, safeErrorId, timestamp);
        
        await fs.mkdir(backupDir, { recursive: true, mode: 0o700 });
        
        console.log("Creating backup in", backupDir, "for", files.length, "file(s)");
        
        const backupManifest = {};
        
        for (const filePath of files) {
            if (!this._isPathWithinAllowedRoots(filePath)) {
                throw new Error(`Refusing backup outside allowed target roots: ${filePath}`);
            }
            // Missing files the patch will create - skip-OK
            try {
                await fs.access(filePath);
            } catch {
                console.warn("File not found, skipping:", filePath);
                continue;
            }

            try {
                // Read file content
                const content = await fs.readFile(filePath);
                
                // Calculate checksum
                const checksum = crypto.createHash('sha256').update(content).digest('hex');
                const fileSize = content.length;
                
                // Unique name from path-with-separators→_ (not bare basename)
                const backupFileName = this._uniqueBackupFileName(filePath);
                const backupFile = path.join(backupDir, backupFileName);
                
                // Write backup file
                await fs.writeFile(backupFile, content);
                
                let finalBackupFile = backupFile;
                let finalSize = fileSize;
                let wasCompressed = false;
                
                // Compress if requested
                if (compress && fileSize > 0) {
                    const compressedFile = backupFile + '.gz';
                    const compressed = await gzip(content);
                    await fs.writeFile(compressedFile, compressed);
                    // Remove uncompressed file
                    await fs.unlink(backupFile);
                    finalBackupFile = compressedFile;
                    finalSize = compressed.length;
                    wasCompressed = true;
                }
                
                backupManifest[filePath] = {
                    checksum: checksum,
                    size: finalSize,
                    backup_path: finalBackupFile,
                    original_size: fileSize,
                    compressed: wasCompressed
                };
                
                console.debug(`Backed up ${filePath} -> ${finalBackupFile} (checksum: ${checksum.substring(0, 16)}...)`);
                
            } catch (err) {
                console.error("Failed to backup file:", filePath, err);
                // Existing listed file failed snapshot - abort (no partial manifest)
                throw new Error(`Failed to backup existing file ${filePath}: ${err.message || err}`);
            }
        }
        
        if (Object.keys(backupManifest).length === 0) {
            throw new Error('No files were successfully backed up');
        }
        
        // Write manifest
        const manifestPath = path.join(backupDir, 'manifest.json');
        const manifestData = {
            error_id: safeErrorId,
            created_at: timestamp,
            files: backupManifest,
            backup_version: 1
        };
        await fs.writeFile(manifestPath, JSON.stringify(manifestData, null, 2), 'utf8');
        
        // Verify backup integrity if requested
        let verified = true;
        if (verify) {
            verified = await this._verifyBackupIntegrity(backupDir, backupManifest);
        }
        
        const metadata = {
            error_id: safeErrorId,
            backup_dir: backupDir,
            files: Object.keys(backupManifest),
            manifest: backupManifest,
            created_at: timestamp,
            verified: verified,
            to_dict: function() {
                return {
                    error_id: this.error_id,
                    backup_dir: this.backup_dir,
                    files: this.files,
                    manifest: this.manifest,
                    created_at: this.created_at,
                    verified: this.verified
                };
            }
        };
        
        console.log("Backup created successfully:", backupDir, "(verified:", verified, ")");
        return metadata;
    }

    /**
     * Verify backup integrity by checking checksums.
     * 
     * @param {string} backupDir - Path to backup directory
     * @param {Object} manifest - Backup manifest
     * @returns {Promise<boolean>} True if all checksums match
     */
    async _verifyBackupIntegrity(backupDir, manifest) {
        console.debug(`Verifying backup integrity in ${backupDir}`);
        
        try {
            for (const [filePath, fileInfo] of Object.entries(manifest)) {
                const backupFilePath = fileInfo.backup_path;
                const expectedChecksum = fileInfo.checksum;
                
                try {
                    await fs.access(backupFilePath);
                } catch {
                    console.error("Backup file not found:", backupFilePath);
                    return false;
                }
                
                // Read and decompress if needed
                let content;
                if (fileInfo.compressed) {
                    const compressed = await fs.readFile(backupFilePath);
                    content = await gunzip(compressed);
                } else {
                    content = await fs.readFile(backupFilePath);
                }
                
                // Verify checksum
                const actualChecksum = crypto.createHash('sha256').update(content).digest('hex');
                
                if (actualChecksum !== expectedChecksum) {
                    console.error(
                        `Checksum mismatch for ${filePath}: ` +
                        `expected ${expectedChecksum.substring(0, 16)}..., got ${actualChecksum.substring(0, 16)}...`
                    );
                    return false;
                }
                
                console.debug(`Verified ${filePath} (checksum: ${expectedChecksum.substring(0, 16)}...)`);
            }
            
            console.log('Backup integrity verification passed');
            return true;
            
        } catch (err) {
            console.error('Backup integrity verification failed:', err);
            return false;
        }
    }

    /**
     * Restore files from a backup.
     * 
     * @param {string} backupDir - Path to backup directory
     * @param {Object} targetFiles - Optional mapping of backup file paths to restore targets
     * @returns {Promise<boolean>} True if restore was successful
     */
    async restoreBackup(backupDir, targetFiles = null) {
        const resolvedBackupDir = path.resolve(backupDir);
        if (!this._isPathWithinBackupRoot(resolvedBackupDir)) {
            console.error("Backup directory outside backup root:", backupDir);
            return false;
        }

        try {
            await fs.access(resolvedBackupDir);
        } catch {
            console.error("Backup directory not found:", backupDir);
            return false;
        }
        
        const manifestPath = path.join(resolvedBackupDir, 'manifest.json');
        try {
            await fs.access(manifestPath);
        } catch {
            console.error("Manifest not found in backup:", manifestPath);
            return false;
        }
        
        try {
            // Load manifest
            const manifestContent = await fs.readFile(manifestPath, 'utf8');
            const manifestData = JSON.parse(manifestContent);
            const files = manifestData.files || {};
            
            console.log("Restoring backup from", resolvedBackupDir);
            
            // Restore each file
            for (const [originalPath, fileInfo] of Object.entries(files)) {
                const backupFilePath = fileInfo.backup_path;
                if (!backupFilePath || !this._isPathWithinBackupRoot(backupFilePath)
                    || !path.resolve(backupFilePath).startsWith(resolvedBackupDir + path.sep)) {
                    console.error("Refusing restore from manifest path outside backup dir:", backupFilePath);
                    return false;
                }
                
                // Determine target file path
                let targetPath;
                if (targetFiles && targetFiles[originalPath]) {
                    targetPath = targetFiles[originalPath];
                } else {
                    targetPath = originalPath;
                }
                if (!this._isPathWithinAllowedRoots(targetPath)) {
                    console.error("Refusing restore outside allowed target roots:", targetPath);
                    return false;
                }
                
                // Ensure target directory exists
                const targetDir = path.dirname(targetPath);
                await fs.mkdir(targetDir, { recursive: true });
                
                // Read and decompress if needed
                let content;
                if (fileInfo.compressed) {
                    const compressed = await fs.readFile(backupFilePath);
                    content = await gunzip(compressed);
                } else {
                    content = await fs.readFile(backupFilePath);
                }
                
                // Write restored file
                await fs.writeFile(targetPath, content);
                
                // Verify restored file checksum
                const restoredChecksum = crypto.createHash('sha256').update(content).digest('hex');
                const expectedChecksum = fileInfo.checksum;
                
                if (restoredChecksum !== expectedChecksum) {
                    console.error(
                        `Restored file checksum mismatch for ${originalPath}: ` +
                        `expected ${expectedChecksum.substring(0, 16)}..., got ${restoredChecksum.substring(0, 16)}...`
                    );
                    return false;
                }
                
                console.debug(`Restored ${originalPath} -> ${targetPath}`);
            }
            
            console.log('Backup restore completed successfully');
            return true;
            
        } catch (err) {
            console.error('Backup restore failed:', err);
            return false;
        }
    }

    /**
     * List available backups.
     * 
     * @param {string|null} errorId - Optional filter by error_id
     * @returns {Promise<Array>} List of backup metadata dictionaries
     */
    async listBackups(errorId = null) {
        const backups = [];
        
        let errorDirs = [];
        if (errorId) {
            const errorDir = path.join(this.backupRoot, errorId);
            try {
                await fs.access(errorDir);
                errorDirs = [errorDir];
            } catch {
                return [];
            }
        } else {
            const entries = await fs.readdir(this.backupRoot);
            for (const entry of entries) {
                const entryPath = path.join(this.backupRoot, entry);
                const stat = await fs.stat(entryPath);
                if (stat.isDirectory()) {
                    errorDirs.push(entryPath);
                }
            }
        }
        
        for (const errorDir of errorDirs) {
            const entries = await fs.readdir(errorDir);
            for (const entry of entries) {
                const backupDir = path.join(errorDir, entry);
                const stat = await fs.stat(backupDir);
                if (stat.isDirectory()) {
                    const manifestPath = path.join(backupDir, 'manifest.json');
                    try {
                        await fs.access(manifestPath);
                        const manifestContent = await fs.readFile(manifestPath, 'utf8');
                        const manifestData = JSON.parse(manifestContent);
                        backups.push({
                            error_id: manifestData.error_id,
                            backup_dir: backupDir,
                            created_at: manifestData.created_at,
                            files_count: Object.keys(manifestData.files || {}).length
                        });
                    } catch (err) {
                        console.warn("Failed to read manifest from", manifestPath, err);
                    }
                }
            }
        }
        
        return backups;
    }

    /** The newest backup made for this error (backup_dir and files), or null. */
    async latestBackup(errorId) {
        const backups = await this.listBackups(this._sanitizeErrorId(errorId));
        const newest = backups.sort((a, b) => String(a.created_at).localeCompare(String(b.created_at))).pop();
        if (!newest) return null;
        const manifest = JSON.parse(await fs.readFile(path.join(newest.backup_dir, 'manifest.json'), 'utf8'));
        return { ...newest, files: Object.keys(manifest.files) };
    }

    // Note: cleanupOldBackups() was removed in v1.44. Connector pre-apply
    // backups are intentionally customer-managed with indefinite retention
    // (see help/connectors/nodejs.md and help/error-management/rollback.md).
    // The Patcherly app's own DB-backup retention is a separate workflow
    // and is unaffected. Reintroduce only if a tenant or auditor
    // requirement makes connector-side pruning concretely necessary.
}

module.exports = { AgentBackupManager };

