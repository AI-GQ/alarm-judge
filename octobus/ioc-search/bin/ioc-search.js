#!/usr/bin/env node

import {
  assertOkResponse,
  defineService,
  fetchWithTimeout,
  grpcInvalidArgumentError,
  grpcUnavailableError,
  missingSecretError,
  readResponseJson,
  runServiceMain,
} from "@chaitin-ai/octobus-sdk";

const API_URL = "https://api.threatbook.cn/v3/scene/dns";
const DEFAULT_BATCH_SIZE = 100;
const REQUEST_TIMEOUT_MS = 30_000;

function toStr(value) {
  return value === null || value === undefined ? "" : String(value);
}

function toBool(value) {
  if (typeof value === "boolean") return value;
  if (value === null || value === undefined || value === "" || value === 0 || value === "0" || value === "false") {
    return false;
  }
  if (value === 1 || value === "1" || value === "true") return true;
  return Boolean(value);
}

function jsonStringify(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value);
  } catch {
    return String(value);
  }
}

function toTagClass(tagClass) {
  return {
    tags: Array.isArray(tagClass?.tags) ? tagClass.tags.map(toStr) : [],
    tagsType: toStr(tagClass?.tags_type),
  };
}

function toRecord(resource, indicatorType, record) {
  const categories = record?.categories ?? {};
  return {
    resource: toStr(resource),
    indicatorType: toStr(indicatorType),
    isMalicious: toBool(record?.is_malicious),
    confidenceLevel: toStr(record?.confidence_level),
    severity: toStr(record?.severity),
    judgments: Array.isArray(record?.judgments) ? record.judgments.map(toStr) : [],
    tagsClasses: Array.isArray(record?.tags_classes) ? record.tags_classes.map(toTagClass) : [],
    categories: {
      firstCats: jsonStringify(categories.first_cats),
      secondCats: jsonStringify(categories.second_cats),
    },
  };
}

async function queryThreatbook(apiKey, resources, batchSize) {
  const records = [];
  for (let i = 0; i < resources.length; i += batchSize) {
    const batch = resources.slice(i, i + batchSize);
    const params = new URLSearchParams({
      apikey: apiKey,
      resource: batch.join(","),
      lang: "zh",
    });
    const url = `${API_URL}?${params.toString()}`;

    const response = await fetchWithTimeout(url, {}, { timeoutMs: REQUEST_TIMEOUT_MS });
    await assertOkResponse(response);
    const { json } = await readResponseJson(response);

    if (!json || Number(json.response_code) !== 0) {
      throw grpcUnavailableError(`threatbook query failed: ${toStr(json?.verbose_msg) || "unknown error"}`);
    }

    const data = json.data ?? {};
    for (const [indicatorType, resourceMap] of Object.entries(data)) {
      if (!resourceMap || typeof resourceMap !== "object") continue;
      for (const [resource, record] of Object.entries(resourceMap)) {
        records.push(toRecord(resource, indicatorType, record));
      }
    }
  }
  return records;
}

const service = defineService({
  handlers: {
    "iocsearch.v1.IocSearchService/Search": async (ctx) => {
      const resources = ctx.request?.resources;
      if (!Array.isArray(resources) || resources.length === 0) {
        throw grpcInvalidArgumentError("resources must be a non-empty list");
      }

      const apiKey = ctx.secret?.apiKey;
      if (!apiKey) {
        throw missingSecretError("secret.apiKey");
      }

      const batchSize = Number(ctx.config?.batchSize);
      const effectiveBatchSize =
        Number.isInteger(batchSize) && batchSize > 0 ? Math.min(batchSize, 100) : DEFAULT_BATCH_SIZE;

      const records = await queryThreatbook(apiKey, resources.map(toStr), effectiveBatchSize);
      return { records };
    },
  },
});

runServiceMain(service);
