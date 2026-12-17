// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

import type { FetchQueryOptions } from "@tanstack/vue-query";
import { watch, type Ref } from "vue";
import { useStore } from "vuex";
import config from "@/aws-exports";
import { queryClient } from "@/composables/query/queryClient";
import { readMembership } from "@/composables/useDashboardRbac";

/** Loads alert delivery lists only for members RBAC lets manage them, and reloads on org switch. */
export function useDeliveryConfigAccess(lists: Ref<unknown[]>[], reload: () => void) {
  const store = useStore();
  const currentOrg = (): string => store.state.selectedOrganization.identifier;
  let access: { org: string; allowed: Promise<boolean> } | undefined;

  const allowed = (org: string) => {
    if (config.isEnterprise === "true" || config.isCloud === "true") return Promise.resolve(true);
    if (access?.org !== org) {
      access = {
        org,
        allowed: readMembership(org).then(
          (member) => member?.enabled !== true || member.can_manage === true,
        ),
      };
    }
    return access.allowed;
  };

  // A read that finishes after an org switch returns the list unchanged, so it never shows the old org's.
  const fetch = async <Key extends readonly unknown[], T>(
    options: FetchQueryOptions<unknown[], Error, unknown[], Key>,
    target: Ref<T>,
  ): Promise<T> => {
    const org = currentOrg();
    const result = (await allowed(org)) ? await queryClient.fetchQuery(options) : [];
    return org === currentOrg() ? (result as T) : target.value;
  };

  watch(
    currentOrg,
    () => {
      access = undefined;
      for (const list of lists) list.value = [];
      reload();
    },
    { flush: "sync" },
  );

  return { fetch };
}
