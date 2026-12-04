require "test_helper"

class VirusTotalControllerTest < ActionDispatch::IntegrationTest
  test "should get query" do
    get virus_total_query_url
    assert_response :success
  end
end
