<!--
  Copyright (C) 2026 dnshelper contributors
  SPDX-License-Identifier: GPL-3.0-or-later

  The health-check results of one zone (get-zone-health): each check and
  each watched record, with the last run's raw result while a change waits
  for enough runs to agree (DESIGN.md, Zone health checks).
-->
<template>
  <NsModal
    size="default"
    :visible="isShown"
    :primary-button-disabled="loading"
    :isLoading="loading"
    @modal-hidden="$emit('hide')"
    @primary-click="load"
  >
    <template slot="title">{{ $t("health.title", { zone }) }}</template>
    <template slot="content">
      <cv-skeleton-text v-if="loading" :paragraph="true" :line-count="6" />
      <NsInlineNotification
        v-else-if="error"
        kind="error"
        :title="$t('health.cannot_load')"
        :description="error"
        :showCloseButton="false"
      />
      <template v-else-if="result && entry">
        <NsInlineNotification
          v-if="result.node_dns === 'unreachable'"
          kind="warning"
          :title="$t('health.node_unreachable_title')"
          :description="$t('health.node_unreachable')"
          :showCloseButton="false"
        />
        <p class="mg-bottom-md">
          {{
            $tc("health.intro", result.threshold, {
              interval: result.interval,
              threshold: result.threshold,
            })
          }}
        </p>
        <p v-if="!entry.enabled" class="mg-bottom-md">
          {{ $t("health.not_enabled") }}
        </p>
        <template v-else>
          <p class="mg-bottom-md">
            <NsTag
              :label="$t('health.status_' + entry.status)"
              :kind="tagKind(entry.status)"
            />
            <span class="note mg-left-sm">{{
              entry.checked
                ? $t("health.checked", { time: when(entry.checked) })
                : $t("health.not_checked_yet")
            }}</span>
          </p>
          <div v-for="name in checkNames" :key="name" class="item mg-bottom-sm">
            <div class="item-head">
              <NsTag
                :label="$t('health.status_' + checkStatus(name))"
                :kind="tagKind(checkStatus(name))"
              />
              <strong class="mg-left-sm">{{
                $t("health.check_" + name)
              }}</strong>
              <span
                v-if="pending(entry.checks[name])"
                class="note mg-left-sm"
                >{{
                  $t("health.last_result", {
                    status: $t(
                      "health.status_" + entry.checks[name].last_result
                    ),
                  })
                }}</span
              >
            </div>
            <div v-if="entry.checks[name]" class="message">
              {{ entry.checks[name].message }}
              <ul v-if="entry.checks[name].details.length" class="details">
                <li v-for="(d, i) in entry.checks[name].details" :key="i">
                  {{ d }}
                </li>
              </ul>
            </div>
          </div>
        </template>
        <h6 class="mg-top-lg mg-bottom-sm">{{ $t("health.watched") }}</h6>
        <p v-if="!entry.records.length" class="note">
          {{ $t("health.no_watched") }}
        </p>
        <div
          v-for="(r, i) in entry.records"
          :key="'r' + i"
          class="item mg-bottom-sm"
        >
          <div class="item-head">
            <NsTag
              v-if="r.status"
              :label="$t('health.status_' + r.status)"
              :kind="tagKind(r.status)"
            />
            <strong class="mg-left-sm values">{{ r.name }} {{ r.type }}</strong>
            <span v-if="r.data" class="values mg-left-sm">{{ r.data }}</span>
            <span v-if="pending(r)" class="note mg-left-sm">{{
              $t("health.last_result", {
                status: $t("health.status_" + r.last_result),
              })
            }}</span>
          </div>
          <div class="message">
            {{ r.message }}
            <span v-if="r.callers && r.callers.length" class="note">
              {{ $t("health.watched_by", { callers: watchers(r.callers) }) }}
            </span>
          </div>
        </div>
      </template>
    </template>
    <template slot="secondary-button">{{ $t("snapshots.close") }}</template>
    <template slot="primary-button">{{ $t("health.reload") }}</template>
  </NsModal>
</template>

<script>
import DnsHelperService from "../mixins/dnshelper";

export default {
  name: "ZoneHealth",
  mixins: [DnsHelperService],
  props: {
    isShown: { type: Boolean, default: false },
    zone: { type: String, default: "" },
  },
  data() {
    return {
      loading: false,
      error: "",
      result: null,
      checkNames: ["delegation", "servers", "serial", "dnssec"],
    };
  },
  computed: {
    entry() {
      return this.result && this.result.zones.length
        ? this.result.zones[0]
        : null;
    },
  },
  watch: {
    isShown(shown) {
      if (shown) {
        this.result = null;
        this.load();
      }
    },
  },
  methods: {
    tagKind(status) {
      return (
        { ok: "green", warning: "magenta", failed: "red" }[status] || "gray"
      );
    },
    checkStatus(name) {
      const c = this.entry.checks[name];
      return c ? c.status : "unknown";
    },
    pending(c) {
      return c && c.last_result && c.last_result !== c.status;
    },
    when(iso) {
      return new Date(iso).toLocaleString();
    },
    watchers(callers) {
      return callers.map((c) => c.replace(/^module\//, "")).join(", ");
    },
    async load() {
      if (!this.zone) {
        return;
      }
      this.loading = true;
      this.error = "";
      try {
        this.result = await this.callAction("get-zone-health", {
          data: { zone: this.zone },
        });
      } catch (err) {
        this.result = null;
        this.error = this.errorText(err);
      }
      this.loading = false;
    },
  },
};
</script>

<style scoped lang="scss">
@import "../styles/carbon-utils";

.item {
  padding: $spacing-03 $spacing-05;
  background-color: rgba(141, 141, 141, 0.08);
}

.item-head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
}

.message {
  margin-top: $spacing-02;
  font-size: 0.875rem;
}

.details {
  margin-top: $spacing-02;
  list-style: disc;
  margin-left: $spacing-05;
}

.values {
  font-family: "IBM Plex Mono", monospace;
  font-size: 0.875rem;
  overflow-wrap: anywhere;
}

.note {
  font-size: 0.875rem;
  opacity: 0.8;
}
</style>
