<!--
  Copyright (C) 2026 dnshelper contributors
  SPDX-License-Identifier: GPL-3.0-or-later

  Check reverse DNS: compare the PTR records of a managed reverse zone with
  the A and AAAA records of every managed zone (audit-ptr, which writes
  nothing), then add the ticked fixes to the Records page's pending changes,
  to review and apply there. See DESIGN.md, Reverse DNS.
-->
<template>
  <NsModal
    size="large"
    :visible="isShown"
    :primary-button-disabled="loading || !audit || !ticked.length"
    :isLoading="loading"
    @modal-hidden="$emit('hide')"
    @primary-click="stage"
  >
    <template slot="title">{{ $t("ptr_audit.title", { zone }) }}</template>
    <template slot="content">
      <p class="mg-bottom-md">{{ $t("ptr_audit.intro") }}</p>
      <NsInlineNotification
        v-if="error"
        kind="error"
        :title="$t('ptr_audit.cannot_check')"
        :description="error"
        :showCloseButton="false"
      />
      <NsInlineNotification
        v-if="audit && audit.errors.length"
        kind="warning"
        :title="$t('ptr_audit.unread_title')"
        :description="
          $t('ptr_audit.unread', {
            zones: audit.errors.map((e) => e.zone).join(', '),
          })
        "
        :showCloseButton="false"
      />
      <cv-skeleton-text
        v-if="loading && !audit"
        :paragraph="true"
        :line-count="5"
      />
      <template v-if="audit">
        <p class="mg-bottom-sm">
          <strong>{{ summary }}</strong>
        </p>
        <p v-if="!shown.length" class="mg-bottom-md">
          {{ $t("ptr_audit.nothing") }}
        </p>
        <table
          v-else
          class="bx--data-table bx--data-table--compact audit-table"
        >
          <thead>
            <tr>
              <th></th>
              <th>{{ $t("ptr_audit.col_status") }}</th>
              <th>{{ $t("ptr_audit.col_address") }}</th>
              <th>{{ $t("ptr_audit.col_hosts") }}</th>
              <th>{{ $t("ptr_audit.col_ptr") }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(f, i) in shown" :key="i">
              <td>
                <NsCheckbox
                  v-if="f.fix"
                  v-model="f.ticked"
                  :value="'fix-' + i"
                  :label="$t('ptr_audit.fix_' + f.status)"
                  :hideLabel="true"
                  :formItem="false"
                />
              </td>
              <td>
                <NsTag
                  :label="$t('ptr_audit.status_' + f.status)"
                  :kind="kinds[f.status]"
                  :title="$t('ptr_audit.help_' + f.status)"
                />
              </td>
              <td class="mono address" :title="f.name">
                {{ f.address || f.name }}
              </td>
              <td class="mono">{{ f.hosts.join(", ") || "-" }}</td>
              <td class="mono">
                {{ f.ptr.join(", ") || "-" }}
                <div v-if="f.fix && f.ticked" class="fix">
                  {{ fixText(f) }}
                </div>
              </td>
            </tr>
          </tbody>
        </table>
        <NsButton
          v-if="audit.counts.ok"
          kind="ghost"
          size="small"
          class="mg-top-sm"
          @click="showOk = !showOk"
          >{{
            showOk
              ? $t("ptr_audit.hide_ok")
              : $t("ptr_audit.show_ok", { count: audit.counts.ok })
          }}</NsButton
        >
      </template>
    </template>
    <template slot="secondary-button">{{ core.$t("common.cancel") }}</template>
    <template slot="primary-button">{{
      $tc("bulk.stage", changes.length, { count: changes.length })
    }}</template>
  </NsModal>
</template>

<script>
import { mapState } from "vuex";
import DnsHelperService from "../mixins/dnshelper";

const KINDS = {
  ok: "green",
  missing: "red",
  different: "red",
  stale: "magenta",
  shared: "cool-gray",
  unknown: "gray",
  unmanaged: "gray",
};

/**
 * The pending changes of the ticked fixes: a PTR replaced by one other is an
 * edit; otherwise its removals and additions.
 */
export function fixChanges(findings) {
  const out = [];
  for (const f of findings) {
    if (!f.fix || !f.ticked) {
      continue;
    }
    const { remove, add } = f.fix;
    if (remove.length === 1 && add.length === 1) {
      out.push({ kind: "edit", old: remove[0], new: add[0] });
      continue;
    }
    for (const r of remove) {
      out.push({ kind: "delete", old: r });
    }
    for (const r of add) {
      out.push({ kind: "add", new: r });
    }
  }
  return out;
}

export default {
  name: "PtrAudit",
  mixins: [DnsHelperService],
  props: {
    isShown: { type: Boolean, default: false },
    zone: { type: String, default: "" },
  },
  data() {
    return {
      audit: null,
      loading: false,
      error: "",
      showOk: false,
      kinds: KINDS,
    };
  },
  computed: {
    ...mapState(["core"]),
    shown() {
      if (!this.audit) {
        return [];
      }
      return this.audit.findings.filter(
        (f) => this.showOk || f.status !== "ok"
      );
    },
    ticked() {
      return this.audit
        ? this.audit.findings.filter((f) => f.fix && f.ticked)
        : [];
    },
    changes() {
      return fixChanges(this.ticked);
    },
    summary() {
      const c = this.audit.counts;
      const parts = Object.keys(KINDS)
        .filter((s) => c[s])
        .map((s) => this.$t("ptr_audit.count_" + s, { count: c[s] }));
      return parts.length ? parts.join(", ") : this.$t("ptr_audit.empty");
    },
  },
  watch: {
    isShown(shown) {
      if (shown) {
        this.run();
      }
    },
  },
  methods: {
    async run() {
      this.audit = null;
      this.error = "";
      this.showOk = false;
      this.loading = true;
      try {
        this.audit = await this.callAction("audit-ptr", {
          data: { zone: this.zone },
        });
      } catch (err) {
        this.error = this.errorText(err);
      }
      this.loading = false;
    },
    fixText(f) {
      if (!f.fix.add.length) {
        return this.$t("ptr_audit.will_delete");
      }
      return this.$t("ptr_audit.will_set", { host: f.fix.add[0].data });
    },
    stage() {
      if (this.changes.length) {
        this.$emit("stage", this.changes);
      }
    },
  },
};
</script>

<style scoped lang="scss">
@import "../styles/carbon-utils";

.audit-table {
  width: 100%;
}

.mono {
  font-family: "IBM Plex Mono", monospace;
  font-size: 0.875rem;
  overflow-wrap: anywhere;
}

// an IPv4 address is never split; IPv6 may still wrap at a colon
.address {
  overflow-wrap: normal;
  white-space: nowrap;
}

.fix {
  font-family: "IBM Plex Sans", sans-serif;
  font-style: italic;
  margin-top: 0.25rem;
}
</style>
