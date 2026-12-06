/** Read-only People views of Nathan's existing identity and resolved directory records. */
export type PeopleState = "active" | "blocked" | "deprovisioned";

export type PeopleManager = { id: string; name: string; email: string };

/** An allowlisted projection; credentials, session data and raw source attributes stay out. */
export type PeoplePerson = {
  id: string;
  name: string;
  email: string;
  emailVerified: boolean;
  state: PeopleState;
  administrator: boolean;
  owner: boolean;
  title: string | null;
  department: string | null;
  division: string | null;
  organization: string | null;
  costCenter: string | null;
  employeeType: string | null;
  level: string | null;
  isManager: boolean;
  directReports: number;
  manager: PeopleManager | null;
};

export type PeopleListResult = {
  people: PeoplePerson[];
  total: number;
  offset: number;
  limit: number;
  hasMore: boolean;
  /** Global distinct facets, independent of the selected page or filters; at most 200 each. */
  departments: string[];
  employeeTypes: string[];
  departmentsMore: boolean;
  employeeTypesMore: boolean;
};

export type PeopleGroup = {
  id: string;
  name: string;
  kind: "static" | "rule" | "generated";
  source: "studio" | "legacy" | "scim";
  member: boolean;
  ownerRole: "primary" | "secondary" | null;
};

/** The existing /directory/user response, retained for administrator attribute governance. */
export type PeopleDirectoryProfile = {
  user: { id: string; email: string };
  catalog: { key: string; label: string }[];
  profile: {
    manager: PeopleManager | null;
    costCenter: string | null;
    department: string | null;
    division: string | null;
    organization: string | null;
    employeeNumber: string | null;
    title: string | null;
    employeeType: string | null;
    level: string | null;
    levelRank: number | null;
    isManager: boolean;
    isManagerSource: "reports" | "flag";
    directReports: number;
  } | null;
  values: { key: string; source: string; value: string; updatedBy: string; updatedAt: number }[];
};

export type PeoplePersonResult = {
  person: PeoplePerson;
  /** At most 100 groups, including ownership without membership. */
  groups: PeopleGroup[];
  groupsMore: boolean;
  /** First 24 direct reports; /directory/org provides paginated branch browsing. */
  reports: PeoplePerson[];
  reportsMore: boolean;
  directory: PeopleDirectoryProfile;
};

export type PeopleOrgResult = {
  focus: PeoplePerson | null;
  manager: PeoplePerson | null;
  /** Roots when id is omitted; otherwise the focus person's direct reports. */
  people: PeoplePerson[];
  total: number;
  offset: number;
  limit: number;
  hasMore: boolean;
  roots: boolean;
};
