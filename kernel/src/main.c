#define pr_fmt(fmt) "[uShield] " fmt

#include <linux/cdev.h>
#include <linux/cred.h>
#include <linux/device.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/uaccess.h>

#include "../include/container.h"
#include "../include/event.h"
#include "../include/internals.h"
#include "../include/process.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("tralsesec");
MODULE_DESCRIPTION("uShield Ring 0 sandbox & telemetry module");
MODULE_VERSION("0.1.0");

/* Shared symbols, defined once here and referenced by the other TUs. */
struct ushield_registry registry;
struct ushield_ring_buffer *ring_buf;

static dev_t ushield_dev;
static struct cdev ushield_cdev;
static struct class *ushield_class;
static struct device *ushield_device;
static unsigned int ring_order;

/* ------------------------------------------------------------------------- */
/* Target rule table                                                         */
/* ------------------------------------------------------------------------- */

/* Caller must hold registry.lock. Returns index or -ENOENT. */
static int target_rule_find_locked(const char *binary_path) {
    for (uint32_t i = 0; i < registry.rule_count; i++) {
        if (registry.target_rules[i] &&
            strncmp(registry.target_rules[i]->binary_path, binary_path, USHIELD_MAX_PATH) == 0)
            return (int)i;
    }
    return -ENOENT;
}

static int target_rule_register(const ushield_target_config_t *cfg) {
    unsigned long flags;
    struct ushield_target_rule *rule;
    int idx;
    int status = 0;

    spin_lock_irqsave(&registry.lock, flags);

    idx = target_rule_find_locked(cfg->binary_path);
    if (idx >= 0) {
        rule = registry.target_rules[idx];
        rule->base_template = cfg->base_template;
        rule->default_perm_mask = cfg->default_perm_mask & USHIELD_PERM_ALL;
    } else if (registry.rule_count < USHIELD_MAX_TARGET_RULES) {
        rule = kzalloc(sizeof(*rule), GFP_KERNEL);
        if (!rule) {
            status = -ENOMEM;
            goto out;
        }
        strscpy(rule->binary_path, cfg->binary_path, sizeof(rule->binary_path));
        rule->base_template = cfg->base_template;
        rule->default_perm_mask = cfg->default_perm_mask & USHIELD_PERM_ALL;
        rule->creator_pid = cp;
        rule->active = 1;
        registry.target_rules[registry.rule_count++] = rule;
    } else {
        status = -ENOMEM;
    }

out:
    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_master(USEP_(SEAL), "target '%s' registered (perms 0x%02x)\n",
                                     cfg->binary_path, cfg->default_perm_mask);
    return status;
}

static int target_rule_unregister(const ushield_target_config_t *cfg) {
    unsigned long flags;
    int idx;
    int status = -ENOENT;

    spin_lock_irqsave(&registry.lock, flags);

    idx = target_rule_find_locked(cfg->binary_path);
    if (idx >= 0) {
        struct ushield_target_rule *rule = registry.target_rules[idx];
        for (uint32_t i = 0; i < rule->layer_count; i++)
            kfree(rule->layers[i]);
        for (uint32_t i = 0; i < rule->patch_count; i++)
            kfree(rule->patches[i]);
        kfree(rule);

        uint32_t last = registry.rule_count - 1;
        if ((uint32_t)idx != last)
            registry.target_rules[idx] = registry.target_rules[last];
        registry.target_rules[last] = NULL;
        registry.rule_count--;
        status = 0;
    }

    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_master(USEP_(STOP), "target '%s' unregistered\n", cfg->binary_path);
    return status;
}

/* Attach a delta layer to the most recently registered active target. The ABI
 * has no path on the layer yet, so this is a placeholder until DELTA grows a
 * target selector. */
static int target_rule_push_delta(const ushield_delta_layer_t *layer) {
    unsigned long flags;
    int status = -ENOENT;

    spin_lock_irqsave(&registry.lock, flags);

    if (registry.rule_count > 0) {
        struct ushield_target_rule *rule = registry.target_rules[registry.rule_count - 1];
        if (rule->layer_count < USHIELD_MAX_DELTA_LAYERS) {
            ushield_delta_layer_t *copy = kmemdup(layer, sizeof(*layer), GFP_KERNEL);
            if (!copy) {
                status = -ENOMEM;
            } else {
                uint32_t slot = rule->layer_count;
                copy->layer_id = slot;
                rule->layers[slot] = copy;
                rule->layer_count++;
                status = 0;
                ushield_produce_event_master(USEP_(CONFIGURE),
                                             "delta %u attached to '%s' (%u mounts, %u envs)\n",
                                             slot, rule->binary_path, layer->mount_count,
                                             layer->env_count);
            }
        } else {
            status = -ENOMEM;
        }
    }

    spin_unlock_irqrestore(&registry.lock, flags);
    return status;
}

static int target_rule_patch(const ushield_resource_patch_t *patch) {
    unsigned long flags;
    int idx;
    int status = -ENOENT;

    spin_lock_irqsave(&registry.lock, flags);

    idx = target_rule_find_locked(patch->binary_path);
    if (idx >= 0) {
        struct ushield_target_rule *rule = registry.target_rules[idx];
        bool updated = false;

        for (uint32_t i = 0; i < rule->patch_count; i++) {
            if (rule->patches[i]->resource_type == patch->resource_type &&
                rule->patches[i]->resource_id == patch->resource_id) {
                memcpy(rule->patches[i], patch, sizeof(*patch));
                updated = true;
                status = 0;
                break;
            }
        }
        if (!updated) {
            if (rule->patch_count < USHIELD_MAX_RESOURCE_PATCHES) {
                ushield_resource_patch_t *copy = kmemdup(patch, sizeof(*patch), GFP_KERNEL);
                if (!copy) {
                    status = -ENOMEM;
                } else {
                    rule->patches[rule->patch_count++] = copy;
                    status = 0;
                }
            } else {
                status = -ENOMEM;
            }
        }
    }

    spin_unlock_irqrestore(&registry.lock, flags);

    if (status == 0)
        ushield_produce_event_master(USEP_(CONFIGURE),
                                     "patched %s:%llu on '%s' (action 0x%02x, errno %d)\n",
                                     ushield_resource_name(patch->resource_type),
                                     (unsigned long long)patch->resource_id, patch->binary_path,
                                     patch->action, patch->override_errno);
    return status;
}

/* ------------------------------------------------------------------------- */
/* Char device                                                               */
/* ------------------------------------------------------------------------- */

static int ushield_open(struct inode *inode, struct file *file) {
    ushield_produce_event_req(USHIELD_EVENT_REQ_OPEN_DEVICE, "device opened by pid %d (uid %u)\n",
                              cp, current_cred()->uid.val);
    return 0;
}

static int ushield_release(struct inode *inode, struct file *file) {
    /* Stop every container without holding the registry lock around the calls
     * (container_stop takes it itself -> would otherwise deadlock). */
    uint32_t count;

    spin_lock(&registry.lock);
    count = registry.containers_count;
    spin_unlock(&registry.lock);

    for (uint32_t i = 0; i < count; i++)
        ushield_container_stop(i);

    ushield_produce_event_req(USHIELD_EVENT_REQ_CLOSE_DEVICE, "device closed by pid %d\n", cp);
    return 0;
}

static bool caller_is_supervisor(void) {
    return current_cred()->uid.val == 0;
}

static long ushield_ioctl(struct file *file, unsigned int cmd, unsigned long arg) {
    switch (cmd) {
    case USHIELD_IOC_PING:
        ushield_produce_event_req(USHIELD_EVENT_REQ_PING, "PING from pid %d\n", cp);
        return 0;

    case USHIELD_IOC_GET_VERSION: {
        uint32_t version = USHIELD_ABI_VERSION;
        return copy_to_user((uint32_t __user *)arg, &version, sizeof(version)) ? -EFAULT : 0;
    }

    case USHIELD_IOC_REGISTER_SUPERVISOR: {
        unsigned long flags;
        pid_t previous;

        if (!caller_is_supervisor()) {
            ushield_produce_event_alarm_permd(0, 0, "pid %d tried to become supervisor\n", cp);
            return -EPERM;
        }

        spin_lock_irqsave(&registry.lock, flags);
        previous = registry.master_daemon_pid;
        if (previous && previous != cp && ushield_process_is_alive(previous)) {
            spin_unlock_irqrestore(&registry.lock, flags);
            ushield_produce_event_alarm(0, 0, "supervisor %d still alive, refusing pid %d\n",
                                        previous, cp);
            return -EBUSY;
        }
        registry.master_daemon_pid = cp;
        spin_unlock_irqrestore(&registry.lock, flags);

        ushield_produce_event_master(USHIELD_EVENT_MASTER_REGISTER, "pid %d is supervisor\n", cp);
        return 0;
    }

    case USHIELD_IOC_UNREGISTER_SUPERVISOR: {
        unsigned long flags;

        spin_lock_irqsave(&registry.lock, flags);
        if (registry.master_daemon_pid == cp)
            registry.master_daemon_pid = 0;
        spin_unlock_irqrestore(&registry.lock, flags);

        ushield_produce_event_master(USHIELD_EVENT_MASTER_UNREGISTER, "pid %d stepped down\n", cp);
        return 0;
    }

    case USHIELD_IOC_SEAL_SELF: {
        uint32_t cid;
        if (copy_from_user(&cid, (uint32_t __user *)arg, sizeof(cid)))
            return -EFAULT;
        return ushield_container_self_seal(cid);
    }

    case USHIELD_IOC_REGISTER_TARGET: {
        ushield_target_config_t cfg;
        if (copy_from_user(&cfg, (void __user *)arg, sizeof(cfg)))
            return -EFAULT;
        cfg.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        if (cfg.binary_path[0] == '\0')
            return -EINVAL;
        return target_rule_register(&cfg);
    }

    case USHIELD_IOC_UNREGISTER_TARGET: {
        ushield_target_config_t cfg;
        if (copy_from_user(&cfg, (void __user *)arg, sizeof(cfg)))
            return -EFAULT;
        cfg.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        return target_rule_unregister(&cfg);
    }

    case USHIELD_IOC_PAUSE_TARGET: {
        uint32_t pid;
        if (copy_from_user(&pid, (uint32_t __user *)arg, sizeof(pid)))
            return -EFAULT;
        return ushield_pause_process((pid_t)pid);
    }

    case USHIELD_IOC_RESUME_TARGET: {
        uint32_t pid;
        if (copy_from_user(&pid, (uint32_t __user *)arg, sizeof(pid)))
            return -EFAULT;
        return ushield_resume_process((pid_t)pid);
    }

    case USHIELD_IOC_PUSH_DELTA: {
        ushield_delta_layer_t *layer = kmalloc(sizeof(*layer), GFP_KERNEL);
        int rc;
        if (!layer)
            return -ENOMEM;
        if (copy_from_user(layer, (void __user *)arg, sizeof(*layer))) {
            kfree(layer);
            return -EFAULT;
        }
        rc = target_rule_push_delta(layer);
        kfree(layer);
        return rc;
    }

    case USHIELD_IOC_PATCH_RESOURCE: {
        ushield_resource_patch_t patch;
        if (copy_from_user(&patch, (void __user *)arg, sizeof(patch)))
            return -EFAULT;
        patch.binary_path[USHIELD_MAX_PATH - 1] = '\0';
        patch.resource_name[USHIELD_MAX_PATH - 1] = '\0';
        return target_rule_patch(&patch);
    }

    case USHIELD_IOC_CONTAINER_CREATE: {
        ushield_container_spec_t spec;
        if (copy_from_user(&spec, (void __user *)arg, sizeof(spec)))
            return -EFAULT;
        return ushield_container_create(&spec);
    }

    case USHIELD_IOC_CONTAINER_START:
    case USHIELD_IOC_CONTAINER_PAUSE:
    case USHIELD_IOC_CONTAINER_STOP:
    case USHIELD_IOC_CONTAINER_DELETE: {
        uint32_t cid;
        if (copy_from_user(&cid, (uint32_t __user *)arg, sizeof(cid)))
            return -EFAULT;
        switch (cmd) {
        case USHIELD_IOC_CONTAINER_START:
            return ushield_container_start(cid);
        case USHIELD_IOC_CONTAINER_PAUSE:
            return ushield_container_pause(cid);
        case USHIELD_IOC_CONTAINER_STOP:
            return ushield_container_stop(cid);
        default:
            return ushield_container_delete(cid);
        }
    }

    case USHIELD_IOC_PROCESS_START:
    case USHIELD_IOC_PROCESS_PAUSE:
    case USHIELD_IOC_PROCESS_STOP: {
        ushield_target_t target;
        if (copy_from_user(&target, (void __user *)arg, sizeof(target)))
            return -EFAULT;
        switch (cmd) {
        case USHIELD_IOC_PROCESS_START:
            return ushield_process_start(target.cid, target.pid);
        case USHIELD_IOC_PROCESS_PAUSE:
            return ushield_process_pause(target.cid, target.pid);
        default:
            return ushield_process_stop(target.cid, target.pid);
        }
    }

    case USHIELD_IOC_PROCESS_CREATE:
    case USHIELD_IOC_PROCESS_CONFIGURE:
        /* Not implemented yet. */
        return -ENOSYS;

    default:
        pr_warn("unknown ioctl 0x%x from pid %d\n", cmd, cp);
        return -ENOTTY;
    }
}

static int ushield_mmap(struct file *file, struct vm_area_struct *vma) {
    unsigned long size = vma->vm_end - vma->vm_start;
    unsigned long pfn;

    if (vma->vm_pgoff != 0)
        return -EINVAL;
    if (size == 0 || size > PAGE_ALIGN(sizeof(struct ushield_ring_buffer)))
        return -EINVAL;

    pfn = virt_to_phys((void *)ring_buf) >> PAGE_SHIFT;
    vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);

    /* ring_buf is one contiguous, page-aligned block from __get_free_pages,
     * so a single remap of the pfn range is all we need. */
    return remap_pfn_range(vma, vma->vm_start, pfn, size, vma->vm_page_prot);
}

static const struct file_operations ushield_fops = {
    .owner = THIS_MODULE,
    .open = ushield_open,
    .release = ushield_release,
    .unlocked_ioctl = ushield_ioctl,
    .mmap = ushield_mmap,
};

static char *ushield_devnode(const struct device *dev, umode_t *mode) {
    if (mode)
        *mode = 0666;
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Module lifecycle                                                          */
/* ------------------------------------------------------------------------- */

static int __init ushield_init(void) {
    int ret;

    pr_info("initializing Ring 0 driver...\n");

    ring_order = get_order(sizeof(struct ushield_ring_buffer));
    ring_buf = (struct ushield_ring_buffer *)__get_free_pages(GFP_KERNEL | __GFP_ZERO, ring_order);
    if (!ring_buf) {
        pr_err("failed to allocate telemetry ring (%lu bytes)\n",
               (unsigned long)sizeof(struct ushield_ring_buffer));
        return -ENOMEM;
    }
    ring_buf->capacity = USHIELD_RING_CAPACITY;

    spin_lock_init(&registry.lock);
    registry.master_daemon_pid = 0;
    registry.containers_count = 0;
    registry.rule_count = 0;

    ret = alloc_chrdev_region(&ushield_dev, 0, 1, USHIELD_DEVICE_NAME);
    if (ret < 0) {
        pr_err("alloc_chrdev_region failed: %d\n", ret);
        goto fail_ring;
    }

    cdev_init(&ushield_cdev, &ushield_fops);
    ushield_cdev.owner = THIS_MODULE;
    ret = cdev_add(&ushield_cdev, ushield_dev, 1);
    if (ret < 0) {
        pr_err("cdev_add failed: %d\n", ret);
        goto fail_region;
    }

    ushield_class = class_create(USHIELD_CLASS_NAME);
    if (IS_ERR(ushield_class)) {
        ret = PTR_ERR(ushield_class);
        pr_err("class_create failed: %d\n", ret);
        goto fail_cdev;
    }
    ushield_class->devnode = ushield_devnode;

    ushield_device = device_create(ushield_class, NULL, ushield_dev, NULL, USHIELD_DEVICE_NAME);
    if (IS_ERR(ushield_device)) {
        ret = PTR_ERR(ushield_device);
        pr_err("device_create failed: %d\n", ret);
        goto fail_class;
    }

    ushield_produce_event_req(USHIELD_EVENT_REQ_INITIALIZE, "module initialized (ABI 0x%08x)\n",
                              USHIELD_ABI_VERSION);
    pr_info("/dev/%s ready (major %d, minor %d)\n", USHIELD_DEVICE_NAME, MAJOR(ushield_dev),
            MINOR(ushield_dev));
    return 0;

fail_class:
    class_destroy(ushield_class);
fail_cdev:
    cdev_del(&ushield_cdev);
fail_region:
    unregister_chrdev_region(ushield_dev, 1);
fail_ring:
    free_pages((unsigned long)ring_buf, ring_order);
    ring_buf = NULL;
    return ret;
}

static void __exit ushield_exit(void) {
    for (uint32_t i = 0; i < registry.rule_count; i++) {
        struct ushield_target_rule *rule = registry.target_rules[i];
        if (!rule)
            continue;
        for (uint32_t j = 0; j < rule->layer_count; j++)
            kfree(rule->layers[j]);
        for (uint32_t j = 0; j < rule->patch_count; j++)
            kfree(rule->patches[j]);
        kfree(rule);
    }
    registry.rule_count = 0;

    while (registry.containers_count > 0)
        ushield_container_delete(registry.containers_count - 1);

    device_destroy(ushield_class, ushield_dev);
    class_destroy(ushield_class);
    cdev_del(&ushield_cdev);
    unregister_chrdev_region(ushield_dev, 1);

    if (ring_buf) {
        free_pages((unsigned long)ring_buf, ring_order);
        ring_buf = NULL;
    }

    pr_info("unloaded cleanly\n");
}

module_init(ushield_init);
module_exit(ushield_exit);
