# Back up managed MongoDB clusters

!!! warning "Developer Preview"
    Operations for MongoDB is a Developer Preview feature. Use it for testing and feedback only, not in production.

Use Operations for MongoDB to take a backup of a managed MongoDB cluster on demand, check the backups in its storage, and delete the ones you no longer need. To take backups on a schedule, see [Schedule backups of managed MongoDB clusters](mongodb-operations-backup-schedules.md). PMM runs Percona Backup for MongoDB (PBM) on the cluster's own hosts to do this.

This page covers clusters that show **Managed** next to their name on **MongoDB > Operations > Fleet**. Its steps use the **Backup** section of a [cluster's details page](mongodb-operations.md#back-up-the-cluster). To open it, click the badge in the cluster's **Backup** column on the **Clusters** tab. To bring a cluster back to one of its backups, see [Restore managed MongoDB clusters](mongodb-operations-restore.md). For the backups that you start from the **Backup** page, see [Back up and restore](../backup/index.md).

## Prerequisites

Any signed-in PMM user can see a cluster's backups. To take or delete a backup, you need the [Admin role](../admin/roles/index.md).

Before you take the first backup, use the cluster's **Backup** section to make sure that:

- PMM installed PBM on the cluster. If it didn't, click **Install PBM**. PMM installs PBM 2.18.0.
- **Back up this cluster** is on in the cluster's **Backup settings**, and a storage is set there.
- The storage settings are applied to PBM. If they aren't, click **Configure PBM**, review the change, and click **Approve and apply**.

Each cluster needs its own storage path. PMM refuses to configure or back up a cluster whose path is the same as another cluster's, contains it, or lies inside it.

## Let PMM place the storage keys

PBM needs a key to reach an S3 storage. In the backup settings, you can type this key into PMM, or give the hosts their own keys or an instance role.

To type a key, select **Keys typed into PMM** under **Storage keys**. If you don't see this option, your PMM Server doesn't offer typed keys yet: give the hosts their own keys or an instance role.

When you apply the settings, PMM stores the key on every member that holds data and restarts `pbm-agent` there, one member at a time. If you apply the same settings again, members that already use the key are normally not restarted. If the files on a host differ from what PMM would write now, for example after an upgrade of systemd, PMM stores the key there again and restarts `pbm-agent`. MongoDB isn't restarted, and you don't put any file on a host yourself.

PMM doesn't write the key to PBM's configuration, to MongoDB, or to a backup. Administrators of a host, and the operating system user that runs `mongod`, can read it there. With systemd 250 or later, the key is encrypted on disk. With systemd 247 to 249, it is in a file that only root can read, but it is not encrypted.

Typed keys need systemd 247 or later on every member that holds data. If a host has an older one, for example Red Hat Enterprise Linux 8 or Ubuntu 20.04, PMM refuses the settings before it changes anything. Choose **Keys on the hosts or an instance role** for that cluster.

If a host already has its own key in `/etc/pbm-agent/storage.env`, PBM uses the typed key and ignores the AWS keys in that file. Other variables in the file stay in effect. PMM leaves the file in place and says so in the backup settings.

### Use one key for each cluster

Create a separate key for each cluster, and limit it at your storage provider to that cluster's path. With the default path template, this is `{project_id}/{cluster_id}` in the bucket.

The backup settings in the UI set the key of one cluster. To set a key for a project or for all clusters, use the PMM API (`PUT /v1/om/settings/backupStorage`), then click **Configure PBM** on each cluster that uses it.

A key that you set for a project or for all clusters is stored on the hosts of every cluster that uses it. Each of those hosts can then read, change, and delete the backups of all of them.

### Replace a storage key

To replace a key without a gap in your backups:
{.power-number}

1. Create the new key at your storage provider. Leave the old one active.
2. In the cluster's **Backup settings**, click **Replace keys**, type the new key, and click **Save**.
3. Review the change and click **Approve and apply**. PMM changes one member at a time.
4. Open the backup settings again. If PMM shows **Do not revoke the old key yet**, the old key is or may be on the hosts that it names. Bring them back, then apply the settings again.
5. Revoke the old key at your storage provider when PMM says that you can.

If a member stops during the change, PMM takes no backup and starts no restore until you apply the settings again, for which every member must be connected.

### When a host is gone for good

PMM can't tell whether a host that it can't reach still has a key, so it keeps asking you not to revoke that key. While the host's member is in the replica set, PMM also can't finish a change of the storage settings. If the host never comes back:
{.power-number}

1. [Remove the lost member from the replica set](https://www.mongodb.com/docs/manual/tutorial/remove-replica-set-member/). Run the command on the primary. If the lost host was the primary, wait until the other members have elected a new one.
2. [Remove the MongoDB service](dashboard-inventory.md#remove-services) of the lost host from PMM. PMM can then change the settings of the other members without this host.
3. Set a new key wherever the old one is used, and apply it. If the old key belongs to a project or to all clusters, apply the new one to every cluster that uses it.
4. Revoke the old key at your storage provider.
5. In the notice about the old key, click **I have replaced this key at the provider**, then **Yes, the key is revoked**. The title of the notice changes to **Marked as replaced at the storage provider**. PMM accepts this only when no managed cluster uses the key any more and no host whose MongoDB service is still in PMM may have it.

If a change of the settings has already failed because `pbm-agent` isn't ok on the lost host, remove the member from the replica set, then click **Resume**. When the change has succeeded, continue with the steps that remain.

!!! warning "Two members are not enough for long"
    A replica set with two members left needs both of them for a majority. If one more stops, the cluster takes no writes. Add a third member soon.

PMM notices at once that a host was stopped. If a host vanishes from the network, PMM can show it as connected for up to about 20 minutes. If PMM waits for such a host while it checks the members, the dialogs that configure PBM, run or delete a backup, restore, or stop managing a cluster say so, usually after about a minute. The dialogs that install and uninstall PBM don't.

PMM can't uninstall PBM from a lost host, so it also refuses to uninstall this cluster. To end PMM's management of the cluster, [stop managing it](#stop-managing-a-cluster) and keep the key: clear **Remove the storage key PMM placed on the hosts** in the dialog. Then delete the key from the remaining hosts yourself.

### Stop managing a cluster

When you stop managing a cluster, PMM removes the key from its hosts by default. Backups that you then run yourself fail until you give the hosts a key. To keep the key, clear **Remove the storage key PMM placed on the hosts** in the dialog.

Before you run your own backups, check that `pbm-agent` runs on every member that holds data. If it doesn't, start it.

If a host isn't connected, PMM can't remove its key and stops. Connect the host and click **Resume**, or abandon the operation, start again with the key kept, and replace the key at your storage provider. If the dialog says that a member has not answered, bring its host back, or click **Cancel** and start again with the key kept.

!!! warning "A key that stays is yours to remove"
    PMM can no longer replace or remove a key that it left on the hosts. If you set the key for a project or for all clusters, these hosts can still reach the backups of the other clusters that use it.

To delete a key that stayed, on each host:
{.power-number}

1. Remove the files `60-pmm-storage.conf` and `60-pmm-storage.env` from `/etc/systemd/system/pbm-agent.service.d/`.
2. Run `systemctl daemon-reload` and restart `pbm-agent`.
3. Remove the files `/etc/credstore.encrypted/pbm_storage` and `/etc/credstore/pbm_storage`, and the directory `/var/lib/pmm-extensions/om-backup/storage-key-previous`, if they exist.

## Back up a cluster

PMM takes a full logical backup while the cluster keeps serving. To take one:
{.power-number}

1. Go to **MongoDB > Operations > Fleet**, select the **Clusters** tab, and click the badge in the cluster's **Backup** column. The cluster's page opens at its **Backup** section.
2. Click **Back up now**. If the button is disabled, hover over it to see why.
3. Check the storage and how many backup agents are ready. If the cluster has a backup policy, choose the rule that keeps the backup in **Keep the backup by**, or **No rule** to keep it until you delete it. Then click **Back up now** again.
4. Follow the steps in the dialog. You can close it at any time, and PMM goes on watching the backup. To open the dialog again, click **Show backup** at the top of the cluster's list of backups.

PMM first checks every member and reads PBM again, and starts nothing if they aren't ready. You can click **Cancel backup** only during this check. After that, you can't stop the backup from PMM.

When the backup ends, the dialog says that it is done, and the list shows its size, its duration, and any warnings.

!!! note ""
    A cluster runs one backup operation at a time. Installing, configuring, or uninstalling PBM, taking a backup, deleting a backup, and restoring one all wait for each other.

## Check the list of backups

To see a cluster's backups, click **⋮**, then **Backups** in its **Backup** section. The list includes the backups that PMM took and the ones that it found in the cluster's storage, for example backups taken with the `pbm` command. The **Taken by** column shows **PMM**, **PMM, on schedule**, or **Found in storage**, with the rule that keeps the backup. The **Restore point** column shows the time that a restore of the backup brings the data back to. The section's **Recent backups** lists the five newest backups, with the rule and policy that took each scheduled one.

The **Status** column shows one of the following states:

| Status | Meaning |
|--------|---------|
| **Running** | PBM is taking the backup. |
| **Done** | The backup finished. |
| **Incomplete** | The backup finished, but it lacks collections that existed when it ended. A restore doesn't bring them back. |
| **Stalled** | PBM reports that the backup stopped making progress. PBM may still be running it. |
| **Failed** | PBM reports that the backup failed. |
| **Cancelled** | Someone cancelled the backup outside PMM. |
| **Not in PBM's current storage** | PBM no longer lists the backup, for example because it was deleted outside PMM or the cluster's storage changed. |
| **Deleting** | PMM is deleting the backup. |

An icon in the **Warnings** column means that there is something to know before you rely on the backup, for example that a collection was dropped or renamed while the backup ran, or that PBM shows the finished backup with an error, for example because files of it are missing. Hover over the icon to read it. The list doesn't show when PMM could not tell whether a backup has a risk, so a backup without an icon can still have one. The check before a restore says so. For the warnings about renamed collections, see [Renamed and dropped collections](mongodb-operations-restore.md#renamed-and-dropped-collections).

PMM updates the list each time it scans the cluster, so a change made outside PMM shows after the next scan. A backup that PMM found in the storage leaves the list once it has been missing for 30 days. PMM keeps at most the newest 2000 of these backups for each cluster. Neither limit applies to a backup whose delete from PMM didn't finish: it stays in the list with its warning.

## Delete a backup

PMM keeps a backup until you delete it, unless a rule of a backup policy keeps it. See [How PMM deletes old backups](mongodb-operations-backup-schedules.md#how-pmm-deletes-old-backups). Check the free space in your storage regularly.

!!! caution ""
    A delete removes the backup from the storage and can't be undone.

To delete a backup:
{.power-number}

1. In the cluster's **Backup** section, click **⋮**, then **Backups**.
2. Open the actions menu in the backup's row and click **Delete backup**. If the action is disabled, hover over it to see why.
3. Check the backup's name, its size, and who took it. If PMM didn't take the backup, delete it only if you know whose it is, because it may belong to another cluster.
4. Click **Delete backup**. When PBM no longer lists the backup, it also leaves the list in PMM.

PMM doesn't delete these backups:

- a backup that is still running
- a backup that isn't in PBM's current storage
- an incremental backup, because PBM deletes it together with every backup that builds on it
- a backup that PBM keeps as the base of point-in-time recovery
- a backup that PMM found in the storage, if the storage path overlaps another cluster's path

After you change the cluster's storage settings, you can delete a backup only after a scan has listed it again.

## Uninstall PBM

To uninstall PBM from a cluster, click **⋮** in the cluster's **Backup** section and click **Uninstall PBM**. The backups in the storage and the cluster's backup settings are kept.

!!! warning "Save your own encryption key first"
    PMM removes the storage keys that it placed on the hosts and deletes the key that you typed for this cluster. A key set for its project or for all clusters stays. PMM also removes every storage key and encryption key from PBM's records in the cluster's database, including keys that you set yourself. If PBM encrypts your backups with a key that you set, save that key before you uninstall. You can't read those backups without it.

## When PMM loses contact with a host

PBM runs on the cluster's hosts, so a backup can go on while PMM can't reach them. PMM reads PBM through the other members where it can, and keeps the backup operation open until it knows how the backup ended or stops waiting.

!!! warning "No other backup can start"
    While a host is out of contact, no other backup of that cluster can start until the operation ends. The same applies to deleting a backup and to changes to PBM. If the operation fails, you must also resume, abandon, or dismiss it first.

An operation that lost contact ends in one of these ways:

- **PMM reaches PBM again**: PMM goes on where it was, and records how the backup ended. You don't have to do anything.
- **The backup stalls**: PBM has reported for at least 5 minutes that the backup makes no progress. The operation fails, and the list shows the backup as **Stalled**.
- **PMM can't read the backup's state**: the reads have failed for at least 10 minutes. The operation fails, but PBM may still be running the backup.
- **PMM can't confirm the start**: PMM looks for the backup in PBM's list. If it can't tell which backup it started, the operation fails, names the ones that it may be, and you can only abandon it.

PMM also stops watching a backup that hasn't ended within 6 hours. PBM may still be running it.

### Resume or abandon the operation

To deal with a failed operation, bring the host back if you can, open the operation with the button at the top of the cluster's list of backups, and choose one of these actions:

- **Resume** makes PMM look again. If the backup may have started, PMM looks for it first and starts a new one only if PBM doesn't show it. For a delete, PMM checks the backup and deletes it only if PBM still lists it.
- **Abandon** ends the operation in PMM only. PBM goes on with a backup or a delete that it is still running. The next scans show how it ended.
- **Dismiss** replaces the other two when PBM has ended the backup, because there is nothing to resume.

If you abandon a backup that PBM is still running, another one can start once it ends. You can delete a stalled backup after you abandon its operation.

If a delete fails because PBM is still running a delete, resume the operation once that delete has ended. If PBM keeps reporting the delete, abandon the operation. The next scan then shows the backup as **Not in PBM's current storage**. As long as PBM reports a running delete, PMM starts no backup and no other delete on the cluster. If the `pbm-agent` that runs a delete from PMM stops, PMM no longer waits for that delete after the next scan.

If a delete may have reached PBM but doesn't finish, PMM doesn't know whether all files of the backup are still there. PMM shows a warning on the backup and doesn't restore it, even if you abandon the delete. The only way out is to delete the backup again.

### Go on after an operation that stopped

If a `pbm-agent` stops while it runs an operation, PBM keeps naming that operation as running. A backup that stalled, or a delete that was started in PMM, doesn't hold up other work. A restore from PMM that stopped, and after which PMM restarted `pbm-agent`, doesn't hold up another restore. For any other operation, PMM says that it gave no sign of life, and starts no backup, delete, or restore on the cluster.

What to do depends on the operation:

- **PBM was reading the storage**: apply the backup settings again. Until then, PBM's list of backups can lack some.
- **A delete that PMM can't match to one of its own**: apply the backup settings again. Until then, a backup can lack some of its files.
- **A restore**: check the cluster and `pbm-agent` on its members. The cluster can be only partly restored. Once nothing runs any more, apply the backup settings again. Until then, PMM starts no backup, even after you mark the cluster as repaired.
- **Another operation**: check the cluster and `pbm-agent` on its members in the same way, then apply the backup settings again.

To apply the backup settings again:
{.power-number}

1. If a backup, a delete, or a restore failed for this reason, abandon its operation.
2. Make sure that `pbm-agent` runs on every member that holds data.
3. If **Back up this cluster** is off in the cluster's **Backup settings**, switch it on, because PMM doesn't apply the settings while it is off.
4. In the cluster's **Backup** section, click **Configure PBM**, even if the settings are unchanged, then click **Approve and apply**. If PBM already has the settings, **Configure PBM** is under **⋮**. PBM reads the storage anew, and backups that lack files get a warning.

If a delete from PMM doesn't finish and a later delete outside PMM stops, PMM can take the later one for its own. This is possible until a backup, a restore, or another delete from PMM finishes, or you apply the backup settings again. After you delete backups with the `pbm` command and `pbm-agent` stops, apply the settings again in any case.

## Check what isn't supported yet

Backups of managed clusters have the following limitations:

- You can take full logical backups only. Physical and incremental backups aren't available.
- You can't stop a running backup from PMM.
