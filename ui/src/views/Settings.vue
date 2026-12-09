<!--
  Copyright (C) 2026 dnshelper contributors
  SPDX-License-Identifier: GPL-3.0-or-later
-->
<template>
  <div>
    <cv-grid fullWidth>
      <cv-row>
        <cv-column class="page-title">
          <h2>{{ $t("settings.title") }}</h2>
        </cv-column>
      </cv-row>
      <cv-row v-if="error.load">
        <cv-column>
          <NsInlineNotification
            kind="error"
            :title="$t('action.get-configuration')"
            :description="error.load"
            :showCloseButton="false"
          />
        </cv-column>
      </cv-row>
      <cv-row>
        <cv-column>
          <cv-tile light>
            <h4 class="mg-bottom-md">{{ $t("settings.snapshots_title") }}</h4>
            <p class="mg-bottom-lg section-intro">
              {{ $t("settings.snapshots_intro") }}
            </p>
            <cv-skeleton-text
              v-if="loading.load"
              :paragraph="true"
              :line-count="4"
            />
            <cv-form v-else @submit.prevent="save">
              <NsTextInput
                v-model.trim="form.snapshot_max_count"
                type="number"
                min="1"
                max="1000"
                :label="$t('settings.max_count')"
                :helper-text="$t('settings.max_count_help')"
                :invalid-message="$t(error.snapshot_max_count)"
                :disabled="loading.save"
                ref="snapshot_max_count"
                class="mg-bottom-md narrow"
              />
              <NsTextInput
                v-model.trim="form.snapshot_max_age_days"
                type="number"
                min="1"
                max="3650"
                :label="$t('settings.max_age')"
                :helper-text="$t('settings.max_age_help')"
                :invalid-message="$t(error.snapshot_max_age_days)"
                :disabled="loading.save"
                ref="snapshot_max_age_days"
                class="mg-bottom-lg narrow"
              />
              <NsInlineNotification
                v-if="error.save"
                kind="error"
                :title="$t('action.configure-module')"
                :description="error.save"
                :showCloseButton="false"
              />
              <NsButton
                kind="primary"
                :icon="Save20"
                :loading="loading.save"
                :disabled="loading.save"
              >
                {{ $t("common.save") }}
              </NsButton>
            </cv-form>
          </cv-tile>
        </cv-column>
      </cv-row>
      <cv-row>
        <cv-column>
          <cv-tile light>
            <h4 class="mg-bottom-md">{{ $t("settings.health_title") }}</h4>
            <p class="mg-bottom-lg section-intro">
              {{ $t("settings.health_intro") }}
            </p>
            <cv-skeleton-text
              v-if="loading.load"
              :paragraph="true"
              :line-count="4"
            />
            <cv-form v-else @submit.prevent="saveHealth">
              <NsTextInput
                v-model.trim="form.health_interval"
                type="number"
                min="5"
                max="1440"
                :label="$t('settings.health_interval')"
                :helper-text="$t('settings.health_interval_help')"
                :invalid-message="$t(error.health_interval)"
                :disabled="loading.saveHealth"
                ref="health_interval"
                class="mg-bottom-md narrow"
              />
              <NsTextInput
                v-model.trim="form.health_threshold"
                type="number"
                min="1"
                max="10"
                :label="$t('settings.health_threshold')"
                :helper-text="$t('settings.health_threshold_help')"
                :invalid-message="$t(error.health_threshold)"
                :disabled="loading.saveHealth"
                ref="health_threshold"
                class="mg-bottom-md narrow"
              />
              <p v-if="healthDelay" class="mg-bottom-lg section-intro">
                {{ $t("settings.health_delay", { minutes: healthDelay }) }}
              </p>
              <NsInlineNotification
                v-if="error.saveHealth"
                kind="error"
                :title="$t('action.configure-module')"
                :description="error.saveHealth"
                :showCloseButton="false"
              />
              <NsButton
                kind="primary"
                :icon="Save20"
                :loading="loading.saveHealth"
                :disabled="loading.saveHealth"
              >
                {{ $t("common.save") }}
              </NsButton>
            </cv-form>
          </cv-tile>
        </cv-column>
      </cv-row>
      <cv-row>
        <cv-column>
          <cv-tile light>
            <h4 class="mg-bottom-md">{{ $t("settings.delegates_title") }}</h4>
            <p class="mg-bottom-md section-intro">
              {{ $t("settings.delegates_intro") }}
            </p>
            <p class="mg-bottom-lg section-intro">
              {{ $t("settings.delegates_warning") }}
            </p>
            <cv-skeleton-text
              v-if="loading.load"
              :paragraph="true"
              :line-count="2"
            />
            <cv-form v-else @submit.prevent="saveDelegates">
              <NsTextInput
                v-model.trim="form.delegates"
                :label="$t('settings.delegates')"
                :placeholder="$t('settings.delegates_placeholder')"
                :helper-text="$t('settings.delegates_help')"
                :invalid-message="error.delegates"
                :disabled="loading.saveDelegates"
                ref="delegates"
                class="mg-bottom-lg"
              />
              <NsInlineNotification
                v-if="error.saveDelegates"
                kind="error"
                :title="$t('action.configure-module')"
                :description="error.saveDelegates"
                :showCloseButton="false"
              />
              <NsButton
                kind="primary"
                :icon="Save20"
                :loading="loading.saveDelegates"
                :disabled="loading.saveDelegates"
              >
                {{ $t("common.save") }}
              </NsButton>
            </cv-form>
          </cv-tile>
        </cv-column>
      </cv-row>
    </cv-grid>
  </div>
</template>

<script>
import { mapState } from "vuex";
import {
  QueryParamService,
  IconService,
  UtilService,
  PageTitleService,
} from "@nethserver/ns8-ui-lib";
import DnsHelperService from "../mixins/dnshelper";

const LIMITS = { snapshot_max_count: 1000, snapshot_max_age_days: 3650 };
const HEALTH_LIMITS = { interval: [5, 1440], threshold: [1, 10] };

export default {
  name: "Settings",
  mixins: [
    DnsHelperService,
    QueryParamService,
    IconService,
    UtilService,
    PageTitleService,
  ],
  pageTitle() {
    return this.$t("settings.title") + " - " + this.appName;
  },
  data() {
    return {
      q: { page: "settings" },
      urlCheckInterval: null,
      form: {
        snapshot_max_count: "",
        snapshot_max_age_days: "",
        delegates: "",
        health_interval: "",
        health_threshold: "",
      },
      loading: {
        load: true,
        save: false,
        saveDelegates: false,
        saveHealth: false,
      },
      error: {
        load: "",
        save: "",
        saveDelegates: "",
        delegates: "",
        snapshot_max_count: "",
        snapshot_max_age_days: "",
        saveHealth: "",
        health_interval: "",
        health_threshold: "",
      },
    };
  },
  computed: {
    ...mapState(["core", "appName", "instanceName"]),
    // minutes until a broken zone is reported: interval x threshold
    healthDelay() {
      const i = Number(this.form.health_interval);
      const t = Number(this.form.health_threshold);
      return Number.isInteger(i) && Number.isInteger(t) && i > 0 && t > 0
        ? i * t
        : 0;
    },
  },
  beforeRouteEnter(to, from, next) {
    next((vm) => {
      vm.watchQueryData(vm);
      vm.urlCheckInterval = vm.initUrlBindingForApp(vm, vm.q.page);
    });
  },
  beforeRouteLeave(to, from, next) {
    clearInterval(this.urlCheckInterval);
    next();
  },
  created() {
    this.load();
  },
  methods: {
    async load() {
      this.loading.load = true;
      this.error.load = "";
      try {
        const config = await this.callAction("get-configuration");
        for (const k of Object.keys(LIMITS)) {
          this.form[k] = String(config.settings[k]);
        }
        this.form.delegates = (config.settings.delegates || []).join(", ");
        this.form.health_interval = String(config.settings.health.interval);
        this.form.health_threshold = String(config.settings.health.threshold);
      } catch (err) {
        this.error.load = this.errorText(err);
      }
      this.loading.load = false;
    },
    async save() {
      this.error.save = "";
      const data = {};
      for (const [k, max] of Object.entries(LIMITS)) {
        this.error[k] = "";
        const n = Number(this.form[k]);
        if (!Number.isInteger(n) || n < 1 || n > max) {
          this.error[k] = "settings.invalid_number";
          this.focusElement(k);
          return;
        }
        data[k] = n;
      }
      this.loading.save = true;
      try {
        await this.callAction("configure-module", { data });
      } catch (err) {
        this.error.save = this.errorText(err);
      }
      this.loading.save = false;
    },
    async saveHealth() {
      this.error.saveHealth = "";
      const health = {};
      for (const [k, [min, max]] of Object.entries(HEALTH_LIMITS)) {
        const field = "health_" + k;
        this.error[field] = "";
        const n = Number(this.form[field]);
        if (!Number.isInteger(n) || n < min || n > max) {
          this.error[field] = "settings.invalid_number";
          this.focusElement(field);
          return;
        }
        health[k] = n;
      }
      this.loading.saveHealth = true;
      try {
        await this.callAction("configure-module", { data: { health } });
      } catch (err) {
        this.error.saveHealth = this.errorText(err);
      }
      this.loading.saveHealth = false;
    },
    async saveDelegates() {
      this.error.saveDelegates = "";
      this.error.delegates = "";
      const delegates = this.form.delegates
        .split(/[\s,]+/)
        .filter((d) => d)
        .map((d) => d.replace(/^module\//, ""));
      this.loading.saveDelegates = true;
      try {
        await this.callAction("configure-module", { data: { delegates } });
        this.form.delegates = [
          ...new Set(delegates.map((d) => d.toLowerCase())),
        ]
          .sort()
          .join(", ");
      } catch (err) {
        const bad =
          err && err.kind === "validation"
            ? err.errors.find((e) => e.field === "delegates")
            : null;
        if (bad) {
          this.error.delegates = this.validationText(bad);
          this.focusElement("delegates");
        } else {
          this.error.saveDelegates = this.errorText(err);
        }
      }
      this.loading.saveDelegates = false;
    },
  },
};
</script>

<style scoped lang="scss">
@import "../styles/carbon-utils";

.section-intro {
  max-width: 50rem;
}

.narrow {
  max-width: 20rem;
}
</style>
