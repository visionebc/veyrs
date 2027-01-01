---
title: API reference: cloud security
purpose: Every HTTP endpoint tagged `cloud security`, generated from the running application's routes.
scope: Method, path, authentication, permissions, parameters, request and response schemas. Behaviour is explained in the functional docs.
version: current
verified: 2026-11-17
status: Verified
sources: [scripts/gen-reference-docs.py, backend/veyrs/main.py, backend/veyrs/api/v1]
related: [api/reference/README.md, API.md]
---

# API reference: cloud security

> [!NOTE]
> GENERATED from the code by `scripts/gen-reference-docs.py` - do not edit by hand. Regenerate with `python3 scripts/gen-reference-docs.py`.


18 operations. Authentication classes are explained in the [reference index](README.md#authentication-classes).

| Method | Path | Summary | Auth | Permissions |
|---|---|---|---|---|
| `GET` | [`/api/v1/cloud/analyses`](#get-apiv1cloudanalyses) | Analyzer runs | Authenticated | `cloud:read` |
| `DELETE` | [`/api/v1/cloud/analyses/{analysis_id}`](#delete-apiv1cloudanalysesanalysis_id) | Delete an analysis (its findings stay) | Authenticated | `cloud:delete` |
| `GET` | [`/api/v1/cloud/analyses/{analysis_id}`](#get-apiv1cloudanalysesanalysis_id) | One analysis with its detections | Authenticated | `cloud:read` |
| `GET` | [`/api/v1/cloud/clusters`](#get-apiv1cloudclusters) | Clusters VEYRS may read | Authenticated | `cloud:read` |
| `POST` | [`/api/v1/cloud/clusters`](#post-apiv1cloudclusters) | Register a cluster (read-only token) | Authenticated | `cloud:admin` |
| `DELETE` | [`/api/v1/cloud/clusters/{cluster_id}`](#delete-apiv1cloudclusterscluster_id) | Remove a cluster | Authenticated | `cloud:admin` |
| `GET` | [`/api/v1/cloud/clusters/{cluster_id}`](#get-apiv1cloudclusterscluster_id) | One cluster | Authenticated | `cloud:read` |
| `PATCH` | [`/api/v1/cloud/clusters/{cluster_id}`](#patch-apiv1cloudclusterscluster_id) | Update a cluster | Authenticated | `cloud:admin` |
| `POST` | [`/api/v1/cloud/clusters/{cluster_id}/collect`](#post-apiv1cloudclusterscluster_idcollect) | Collect RBAC and workloads now (GET-only) | Authenticated | `cloud:write` |
| `POST` | [`/api/v1/cloud/discovery/apply`](#post-apiv1clouddiscoveryapply) | Register the cloud resources of a Prowler report as assets | Authenticated | `cloud:write` |
| `POST` | [`/api/v1/cloud/discovery/preview`](#post-apiv1clouddiscoverypreview) | Which cloud resources a Prowler report would register | Authenticated | `cloud:read` |
| `POST` | [`/api/v1/cloud/docker/analyze`](#post-apiv1clouddockeranalyze) | Analyse `docker inspect` output and/or a daemon.json | Authenticated | `cloud:write` |
| `GET` | [`/api/v1/cloud/overview`](#get-apiv1cloudoverview) | Cloud posture overview | Authenticated | `cloud:read` |
| `POST` | [`/api/v1/cloud/posture/imports`](#post-apiv1cloudpostureimports) | Import a Prowler, kube-bench, Trivy k8s or Checkov report | Authenticated | `cloud:write` |
| `GET` | [`/api/v1/cloud/posture/overview`](#get-apiv1cloudpostureoverview) | Open posture findings by scanner, severity, account, region, service | Authenticated | `cloud:read` |
| `GET` | [`/api/v1/cloud/posture/runs`](#get-apiv1cloudpostureruns) | Posture imports | Authenticated | `cloud:read` |
| `GET` | [`/api/v1/cloud/posture/runs/{run_id}`](#get-apiv1cloudposturerunsrun_id) | One posture import | Authenticated | `cloud:read` |
| `POST` | [`/api/v1/cloud/rbac/analyze`](#post-apiv1cloudrbacanalyze) | Analyse a `kubectl get roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json` dump | Authenticated | `cloud:write` |

## GET /api/v1/cloud/analyses

**Analyzer runs**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:336` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `kind` | query | string (nullable) | no |  |  |
| `cluster_id` | query | string (uuid) (nullable) | no |  |  |
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/cloud/analyses/{analysis_id}

**Delete an analysis (its findings stay)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:delete` |
| Success status | 204 |
| Handler | `backend/veyrs/features/cloud/api.py:362` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `analysis_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/analyses/{analysis_id}

**One analysis with its detections**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:348` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `analysis_id` | path | string (uuid) | yes |  |  |
| `severity` | query | string (nullable) | no |  |  |
| `rule` | query | string (nullable) | no |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/clusters

**Clusters VEYRS may read**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:188` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/clusters

**Register a cluster (read-only token)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:admin` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cloud/api.py:195` |

**Request body** (`application/json`, required): `CloudClusterIn`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## DELETE /api/v1/cloud/clusters/{cluster_id}

**Remove a cluster**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:admin` |
| Success status | 204 |
| Handler | `backend/veyrs/features/cloud/api.py:262` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cluster_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `204` | Successful Response | - |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/clusters/{cluster_id}

**One cluster**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:219` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cluster_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## PATCH /api/v1/cloud/clusters/{cluster_id}

**Update a cluster**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:admin` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:224` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cluster_id` | path | string (uuid) | yes |  |  |

**Request body** (`application/json`, required): `CloudClusterPatch`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/clusters/{cluster_id}/collect

**Collect RBAC and workloads now (GET-only)**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:270` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `cluster_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/discovery/apply

**Register the cloud resources of a Prowler report as assets**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:write` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:393` |

**Request body** (`multipart/form-data`, required): `Body_discovery_apply_api_v1_cloud_discovery_apply_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/discovery/preview

**Which cloud resources a Prowler report would register**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:376` |

**Request body** (`multipart/form-data`, required): `Body_discovery_preview_api_v1_cloud_discovery_preview_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/docker/analyze

**Analyse `docker inspect` output and/or a daemon.json**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cloud/api.py:310` |

**Request body** (`multipart/form-data`): `Body_docker_upload_api_v1_cloud_docker_analyze_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/overview

**Cloud posture overview**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:56` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/posture/imports

**Import a Prowler, kube-bench, Trivy k8s or Checkov report**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cloud/api.py:70` |

**Request body** (`multipart/form-data`, required): `Body_import_posture_api_v1_cloud_posture_imports_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/posture/overview

**Open posture findings by scanner, severity, account, region, service**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:111` |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/posture/runs

**Posture imports**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:95` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `limit` | query | integer | no | ≥ 1; ≤ 500; default `50` |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## GET /api/v1/cloud/posture/runs/{run_id}

**One posture import**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:read` |
| Success status | 200 |
| Handler | `backend/veyrs/features/cloud/api.py:103` |

**Parameters**

| Name | In | Type | Required | Constraints | Description |
|---|---|---|---|---|---|
| `run_id` | path | string (uuid) | yes |  |  |

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `200` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## POST /api/v1/cloud/rbac/analyze

**Analyse a `kubectl get roles,clusterroles,rolebindings,clusterrolebindings,pods -A -o json` dump**

| | |
|---|---|
| Authentication | Authenticated |
| Permissions | `cloud:write` |
| Success status | 201 |
| Handler | `backend/veyrs/features/cloud/api.py:284` |

**Request body** (`multipart/form-data`, required): `Body_rbac_upload_api_v1_cloud_rbac_analyze_post`

**Responses**

| Status | Meaning | Body |
|---|---|---|
| `201` | Successful Response | object |
| `422` | Validation Error | `HTTPValidationError` |
| `401` | Missing or invalid credential (added by the auth dependency) | `{detail}` |
| `403` | Authenticated but lacking a listed permission or outside team scope | `{detail}` |

## Schemas

Request and response models used on this page.

#### `Body_discovery_apply_api_v1_cloud_discovery_apply_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |

#### `Body_discovery_preview_api_v1_cloud_discovery_preview_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |

#### `Body_docker_upload_api_v1_cloud_docker_analyze_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `inspect` | string (nullable) | no |  |  |
| `daemon` | string (nullable) | no |  |  |
| `label` | string (nullable) | no |  |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |

#### `Body_import_posture_api_v1_cloud_posture_imports_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |
| `source` | string (nullable) | no |  |  |
| `target_asset` | string (nullable) | no |  |  |

#### `Body_rbac_upload_api_v1_cloud_rbac_analyze_post`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `file` | string | yes |  |  |
| `label` | string (nullable) | no |  |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `include_system_namespaces` | boolean | no | default `false` |  |

#### `CloudClusterIn`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string | yes | min length 1; max length 160 |  |
| `server_url` | string | yes | min length 8; max length 500 |  |
| `token` | string (nullable) | no | max length 8192 |  |
| `ca_pem` | string (nullable) | no | max length 65536 |  |
| `verify_tls` | boolean | no | default `true` |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `collect_interval_hours` | integer | no | ≥ 0.0; ≤ 720.0; default `0` |  |
| `include_system_namespaces` | boolean | no | default `false` |  |
| `enabled` | boolean | no | default `true` |  |

#### `CloudClusterPatch`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `name` | string (nullable) | no | min length 1; max length 160 |  |
| `server_url` | string (nullable) | no | min length 8; max length 500 |  |
| `token` | string (nullable) | no | max length 8192 |  |
| `clear_token` | boolean | no | default `false` |  |
| `ca_pem` | string (nullable) | no | max length 65536 |  |
| `verify_tls` | boolean (nullable) | no |  |  |
| `asset_id` | string (uuid) (nullable) | no |  |  |
| `clear_asset` | boolean | no | default `false` |  |
| `collect_interval_hours` | integer (nullable) | no | ≥ 0.0; ≤ 720.0 |  |
| `include_system_namespaces` | boolean (nullable) | no |  |  |
| `enabled` | boolean (nullable) | no |  |  |

#### `HTTPValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `detail` | array of `ValidationError` | no |  |  |

#### `ValidationError`

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `loc` | array of string \| integer | yes |  |  |
| `msg` | string | yes |  |  |
| `type` | string | yes |  |  |
| `input` | object | no |  |  |
| `ctx` | object | no |  |  |
