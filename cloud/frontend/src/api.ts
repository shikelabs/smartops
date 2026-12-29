import { translate } from './i18n';

class CloudApiError extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

// Older Cloud releases provide localized detail strings. Only classify known
// conditions here. Never display provider messages, validation input or URLs.
function describe(status: number, detail: string) {
  if (status === 401) return translate('errorCloudSession');
  if (status === 403) return translate('errorCloudDenied');
  if (status === 404) return translate('errorCloudGone');
  if (status === 429) return translate('errorCloudBusy');
  if (detail.includes('模型仍被默认设置或许可证授权引用')) return translate('errorModelInUse');
  if (detail.includes('模型路由仍被许可证授权引用')) return translate('errorRouteInUse');
  if (detail.includes('模型路由名称已存在')) return translate('errorRouteDuplicate');
  if (/模型尚未通过健康测试|模型已停用，不能测试/.test(detail)) return translate('errorModelHealth');
  if (detail.includes('模型连通性测试失败')) return translate('errorModelConnection');
  if (detail.includes('SMARTOPS_CLOUD_ENCRYPTION_KEY')) return translate('errorCloudKey');
  if (detail.includes('供应商地址')) return translate('errorModelUrl');
  if (detail.includes('相同上游模型')) return translate('errorModelConflict');
  if (detail.includes('路由目标') || detail.includes('健康模型目标')) return translate('errorTargets');
  if (/允许模型|允许路由/.test(detail)) return translate('errorModelSelection');
  if (status === 409) return translate('errorCloudConflict');
  if (status === 400 || status === 422) return translate('errorCloudInput');
  if (status >= 500) return translate('errorCloudUnavailable');
  return translate('requestFailed', { v0: status });
}

export async function apiJson<T = unknown>(url: string, options?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(url, options);
  } catch (reason) {
    if (options?.signal?.aborted) throw reason;
    throw new CloudApiError(503, translate('errorCloudUnavailable'));
  }
  if (!response.ok) {
    if (response.status === 401 && url !== '/api/auth/login') {
      window.dispatchEvent(new Event('smartops-auth-expired'));
    }
    const data = await response.json().catch(() => null);
    const detail = typeof data?.detail === 'string' ? data.detail : '';
    throw new CloudApiError(response.status, describe(response.status, detail));
  }
  if (response.status === 204) return undefined as T;
  try {
    return (await response.json()) as T;
  } catch (reason) {
    if (options?.signal?.aborted) throw reason;
    throw new CloudApiError(502, translate('errorCloudUnavailable'));
  }
}
