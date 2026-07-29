import { createTrigger, TriggerStrategy } from '@activepieces/pieces-framework';
import {
  DedupeStrategy,
  Polling,
  pollingHelper,
  HttpMethod,
} from '@activepieces/pieces-common';
import { publoraAuth } from '../auth';
import { publoraApiCall, PubloraPost } from '../common/client';

/** Guards against walking the whole history if the account is very busy. */
const MAX_PAGES = 20;
const PAGE_SIZE = 100;

type ListPostsResponse = {
  posts: PubloraPost[];
  pagination?: {
    hasNextPage?: boolean;
  };
};

/**
 * A post group is not filtered by status server-side: a group that succeeded on
 * one channel and failed on another is `partially_published`, and that success
 * still deserves to fire the trigger. The per-platform status decides.
 */
async function fetchPublishedPosts(apiKey: string, lastFetchEpochMS: number) {
  const posts: PubloraPost[] = [];

  for (let page = 1; page <= MAX_PAGES; page++) {
    const response = await publoraApiCall<ListPostsResponse>({
      apiKey,
      method: HttpMethod.GET,
      resourceUri: '/list-posts',
      query: {
        sortBy: 'updatedAt',
        sortOrder: 'desc',
        limit: String(PAGE_SIZE),
        page: String(page),
        ...(lastFetchEpochMS > 0
          ? { fromDate: new Date(lastFetchEpochMS).toISOString() }
          : {}),
      },
    });

    posts.push(...response.posts);

    if (!response.pagination?.hasNextPage) {
      break;
    }
  }

  return posts.filter((post) =>
    post.platforms.some((platform) => platform.status === 'published')
  );
}

const polling: Polling<string, Record<string, never>> = {
  strategy: DedupeStrategy.TIMEBASED,
  items: async ({ auth, lastFetchEpochMS }) => {
    const posts = await fetchPublishedPosts(auth, lastFetchEpochMS);

    return posts.map((post) => ({
      // Publishing happens per platform, so the delivery time is the last
      // update rather than the time the post was scheduled.
      epochMilliSeconds: new Date(post.updatedAt).getTime(),
      data: post,
    }));
  },
};

export const newPublishedPostTrigger = createTrigger({
  auth: publoraAuth,
  name: 'new_published_post',
  displayName: 'New Published Post',
  description: 'Fires when a post has been published to a social account.',
  props: {},
  sampleData: {
    postGroupId: '6a69d9249cb8bda13a0c7be3',
    content: 'Summer drop is live — three new colourways.',
    status: 'published',
    scheduledTime: '2026-07-29T10:44:40.516Z',
    createdAt: '2026-07-29T10:42:44.932Z',
    updatedAt: '2026-07-29T10:51:33.547Z',
    platforms: [
      {
        platformId: 'linkedin-n20H8w1Omj',
        platform: 'linkedin',
        status: 'published',
      },
    ],
    mediaUrls: [],
  },
  type: TriggerStrategy.POLLING,
  async test(context) {
    return await pollingHelper.test(polling, context);
  },
  async onEnable(context) {
    await pollingHelper.onEnable(polling, context);
  },
  async onDisable(context) {
    await pollingHelper.onDisable(polling, context);
  },
  async run(context) {
    return await pollingHelper.poll(polling, context);
  },
});
